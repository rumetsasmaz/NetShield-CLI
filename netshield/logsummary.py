"""Summarise server logs: who talks to the server, what fails, who fails to log in.

Understands web access logs in common/combined format (Apache, nginx,
LiteSpeed) and OpenSSH messages from auth.log / secure. Files are read line by
line, so size does not matter; .gz files are opened directly. Everything stays
on this machine.
"""

import gzip
import ipaddress
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache

_ACCESS = re.compile(
    r'^(?:(?P<vhost>[\w.\-]+(?::\d+)?) )?(?P<ip>[0-9A-Fa-f:.]+) \S+ (?P<user>.+?) '
    r'\[(?P<time>[^\]]+)\] "(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<size>\d+|-)')
# The user name in these messages is chosen by whoever connects, so it may imitate log text:
# the message must start right after the syslog prefix, and the address is the LAST "from".
_SSHD = r"^[^\[\]]*\bsshd(?:-session)?\[\d+\]: "
_SSH_FAILED = re.compile(_SSHD + r"(?:message repeated (?P<times>\d+) times: \[ )?"
                         r"Failed \S+ for (?:invalid user )?(?P<user>.*) from (?P<ip>[0-9A-Fa-f:.]+) port \d+")
_SSH_ACCEPTED = re.compile(_SSHD + r"Accepted \S+ for (?P<user>.*) from (?P<ip>[0-9A-Fa-f:.]+) port \d+")
_SSH_ANY = re.compile(_SSHD)
LOGIN_PATHS = ("login", "signin", "giris", "admin", "auth")


def printable(text, limit=100):
    """Log content is written by strangers: neutralise terminal escape codes before showing it."""
    clean = "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" for ch in text)
    return clean[:limit - 3] + "..." if len(clean) > limit else clean


@dataclass
class LogSummary:
    files: list = field(default_factory=list)
    lines: int = 0
    unparsed: int = 0
    requests: int = 0
    bytes_sent: int = 0
    first: datetime = None
    last: datetime = None
    statuses: Counter = field(default_factory=Counter)
    ips: Counter = field(default_factory=Counter)
    paths: Counter = field(default_factory=Counter)
    not_found: Counter = field(default_factory=Counter)
    server_errors: Counter = field(default_factory=Counter)
    peak: dict = field(default_factory=dict)              # ip -> most requests in one minute
    failed_by_ip: Counter = field(default_factory=Counter)
    failed_users: Counter = field(default_factory=Counter)
    accepted: Counter = field(default_factory=Counter)    # (user, ip) -> logins
    suspicious: list = field(default_factory=list)        # logins that followed many failures
    _minute: dict = field(default_factory=dict, repr=False)

    def failed_logins(self):
        return sum(self.failed_by_ip.values())

    def error_rate(self, kind):
        """Share of requests with status kind xx, in percent."""
        hits = sum(n for status, n in self.statuses.items() if status // 100 == kind)
        return 100 * hits / self.requests if self.requests else 0.0

    def to_dict(self, top=10):
        def ranked(counter):
            return [{"value": k, "count": n} for k, n in counter.most_common(top)]

        return {"files": self.files, "lines": self.lines, "unparsed": self.unparsed,
                "requests": self.requests, "bytes_sent": self.bytes_sent,
                "first": self.first.isoformat() if self.first else None,
                "last": self.last.isoformat() if self.last else None,
                "statuses": {str(k): v for k, v in sorted(self.statuses.items())},
                "client_error_percent": round(self.error_rate(4), 1),
                "server_error_percent": round(self.error_rate(5), 1),
                "top_ips": [{**row, "peak_per_minute": self.peak.get(row["value"], 0)} for row in ranked(self.ips)],
                "top_paths": ranked(self.paths), "not_found": ranked(self.not_found),
                "server_errors": ranked(self.server_errors),
                "failed_logins": self.failed_logins(), "failed_by_ip": ranked(self.failed_by_ip),
                "failed_users": ranked(self.failed_users),
                "accepted_logins": [{"user": u, "ip": ip, "count": n}
                                    for (u, ip), n in self.accepted.most_common(top)],
                "logins_after_failures": self.suspicious}


@lru_cache(maxsize=50_000)          # the same few values repeat on most lines
def _valid_ip(text):
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


@lru_cache(maxsize=1_000)
def _parse_time(text):
    try:
        return datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None


def _add_access(summary, match, ip):
    status = int(match["status"])
    parts = match["request"].split(" ")
    method, path = (parts[0], parts[1]) if len(parts) >= 2 else ("-", match["request"])
    path = path.split("?", 1)[0]                          # query strings may hold tokens; not needed here
    summary.requests += 1
    summary.statuses[status] += 1
    summary.ips[ip] += 1
    summary.paths[path] += 1
    if match["size"] != "-":
        summary.bytes_sent += int(match["size"])
    if status == 404:
        summary.not_found[path] += 1
    elif status >= 500:
        summary.server_errors[path] += 1
    if method == "POST" and status in (401, 403, 429) and any(word in path.lower() for word in LOGIN_PATHS):
        summary.failed_by_ip[ip] += 1
    moment = _parse_time(match["time"])
    if moment is None:
        return
    summary.first = min(summary.first or moment, moment)
    summary.last = max(summary.last or moment, moment)
    # Requests are logged when they finish, so lines are only nearly in order: keep a few
    # recent minutes per address (not all of them, to stay small on huge logs).
    minute = int(moment.timestamp()) // 60
    minutes = summary._minute.setdefault(ip, {})
    minutes[minute] = minutes.get(minute, 0) + 1
    summary.peak[ip] = max(summary.peak.get(ip, 0), minutes[minute])
    if len(minutes) > 5:
        del minutes[min(minutes)]


def summarize(lines, threshold=5, summary=None, streaks=None):
    """Feed log lines into a LogSummary. `threshold`: failures before a login is worth a look."""
    summary = summary if summary is not None else LogSummary()
    streaks = streaks if streaks is not None else defaultdict(int)     # ip -> failures since last success
    for raw in lines:
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        summary.lines += 1
        match = _ACCESS.match(line)
        if match and (ip := _valid_ip(match["ip"])):
            _add_access(summary, match, ip)
            continue
        match = _SSH_FAILED.match(line)
        if match and (ip := _valid_ip(match["ip"])):
            times = int(match["times"] or 1)
            summary.failed_by_ip[ip] += times
            summary.failed_users[match["user"]] += times
            streaks[ip] += times
            continue
        match = _SSH_ACCEPTED.match(line)
        if match and (ip := _valid_ip(match["ip"])):
            summary.accepted[(match["user"], ip)] += 1
            if streaks[ip] >= threshold:
                summary.suspicious.append({"user": match["user"], "ip": ip, "failures_before": streaks[ip]})
            streaks[ip] = 0
            continue
        if not _SSH_ANY.match(line):                     # other sshd messages are simply not counted
            summary.unparsed += 1
    return summary


def summarize_files(paths, threshold=5):
    summary, streaks = LogSummary(), defaultdict(int)
    for path in paths:
        summary.files.append(str(path))
        if path == "-":
            summarize(sys.stdin, threshold, summary, streaks)
            continue
        with open(path, "rb") as probe:
            opener = gzip.open if probe.read(2) == b"\x1f\x8b" else open
        try:
            with opener(path, "rt", encoding="utf-8", errors="replace") as file:
                summarize(file, threshold, summary, streaks)
        except (EOFError, gzip.BadGzipFile) as error:
            raise ValueError(f"{path}: damaged gzip file ({error})") from None
    return summary


def report_lines(summary, top=10, threshold=5):
    lines = [("title", f"Log summary: {', '.join(summary.files)}"),
             ("info", f"{summary.lines} lines" + (f", {summary.unparsed} not recognised" if summary.unparsed else ""))]

    def section(title, counter, role="plain", extra=None):
        if counter:
            lines.extend([("plain", ""), ("title", title)])
            for value, count in counter.most_common(top):
                note = extra(value) if extra else ""
                lines.append((role, f"  {count:>8}  {printable(str(value))}{note}"))

    if summary.requests:
        if summary.first:
            lines.append(("info", f"{summary.first:%Y-%m-%d %H:%M} to {summary.last:%Y-%m-%d %H:%M}"))
        lines += [("plain", ""), ("title", "Web requests"),
                  ("plain", f"  {summary.requests} requests from {len(summary.ips)} addresses, "
                            f"{summary.bytes_sent / 1_048_576:.1f} MB sent"),
                  ("plain", "  status: " + ", ".join(f"{k}: {v}" for k, v in sorted(summary.statuses.items())))]
        client, server = summary.error_rate(4), summary.error_rate(5)
        lines.append(("warn" if client >= 20 else "plain", f"  client errors (4xx): {client:.1f}%"))
        lines.append(("error" if server >= 1 else "plain", f"  server errors (5xx): {server:.1f}%"))
        section("Busiest addresses", summary.ips,
                extra=lambda ip: f"   (peak {summary.peak.get(ip, 0)}/min)")
        section("Most requested", summary.paths)
        section("Not found (404)", summary.not_found)
        section("Pages with server errors", summary.server_errors, "error")

    if summary.failed_by_ip or summary.accepted:
        lines += [("plain", ""), ("title", "Logins"),
                  ("plain", f"  {summary.failed_logins()} failed, {sum(summary.accepted.values())} successful (SSH)")]
        section("Failed logins by address", summary.failed_by_ip,
                extra=lambda ip: "   <- many" if summary.failed_by_ip[ip] >= threshold else "")
        section("User names tried", summary.failed_users)
        for item in summary.suspicious[:top]:
            lines.append(("error", f"  ! {printable(item['user'])} logged in from {item['ip']} after "
                                   f"{item['failures_before']} failures: check that this was you"))
    if not summary.requests and not summary.failed_by_ip and not summary.accepted:
        lines.append(("warn", "Nothing recognised. Supported: web access logs (common/combined) and OpenSSH logs."))
    return lines
