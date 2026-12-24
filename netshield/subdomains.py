"""Passive subdomain discovery from Certificate Transparency (CT) logs.

Every publicly trusted TLS certificate is recorded in public CT logs, so the
names on a company's certificates reveal many of its subdomains. Nothing is
sent to the target: the queries go to two public CT search services, crt.sh
and SSLMate CertSpotter (they learn which domain you searched for).

Optionally each name is resolved through DNS, which shows which ones still
exist and flags CNAMEs whose target no longer exists ("dangling" records,
a possible subdomain-takeover lead that must be verified by hand).

Finding a subdomain is NOT permission to test it: check the programme scope.
"""

import http.client
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from netshield import dnsclient
from netshield.log import logger

CRTSH_URL = "https://crt.sh/?q={query}&output=json"
CERTSPOTTER_URL = ("https://api.certspotter.com/v1/issuances?domain={domain}"
                   "&include_subdomains=true&expand=dns_names{after}")
_HEADERS = {"User-Agent": "NetShield-CLI passive subdomain discovery"}
_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")
_MAX_PAGES = 10


class DiscoveryError(ValueError):
    pass


@dataclass
class Subdomain:
    name: str
    sources: list = field(default_factory=list)
    first_seen: str = ""          # earliest certificate not_before
    last_valid: str = ""          # latest certificate not_after
    wildcard: bool = False        # only seen as *.name
    addresses: list = field(default_factory=list)
    cname: str = ""
    status: str = ""              # "", "resolves", "no record", "dangling CNAME"

    @property
    def cert_current(self):
        moment = _parse_time(self.last_valid)
        return bool(moment and moment > datetime.now(timezone.utc))


@dataclass
class Discovery:
    domain: str
    subdomains: list = field(default_factory=list)
    errors: dict = field(default_factory=dict)      # source -> message
    notes: list = field(default_factory=list)

    def to_dict(self):
        data = asdict(self)
        for item, sub in zip(data["subdomains"], self.subdomains):
            item["cert_current"] = sub.cert_current
        return data


def _parse_time(text):
    if not text:
        return None
    text = text.strip().replace("Z", "+00:00")
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def normalize_domain(domain):
    domain = domain.strip().lower().split("://")[-1].split("/")[0].split(":")[0].rstrip(".")
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        raise DiscoveryError(f"'{domain}' is not a valid domain name") from None
    if "." not in domain or not all(_LABEL.match(label) for label in domain.split(".")):
        raise DiscoveryError(f"'{domain}' is not a valid domain name")
    return domain


def clean_name(raw, domain):
    """Return (name, was_wildcard) for a certificate name under domain, else (None, False)."""
    name = raw.strip().lower().rstrip(".")
    wildcard = name.startswith("*.")
    if wildcard:
        name = name[2:]
    if name != domain and not name.endswith("." + domain):
        return None, False
    if not all(_LABEL.match(label) for label in name.split(".")):
        return None, False                       # emails, spaces, garbage in CN fields
    return name, wildcard


# --- sources: each returns [(name, not_before, not_after)] -------------------------
def _get_json(url, timeout):
    request = urllib.request.Request(url, headers=_HEADERS)
    with urllib.request.urlopen(request, timeout=timeout, context=ssl.create_default_context()) as response:
        return json.loads(response.read(50_000_000).decode("utf-8", errors="replace"))


def parse_crtsh(entries):
    names = []
    for entry in entries if isinstance(entries, list) else []:
        for raw in str(entry.get("name_value", "")).splitlines() + [str(entry.get("common_name", ""))]:
            names.append((raw, entry.get("not_before", ""), entry.get("not_after", "")))
    return names


def parse_certspotter(entries):
    names = []
    for entry in entries if isinstance(entries, list) else []:
        for raw in entry.get("dns_names") or []:
            names.append((raw, entry.get("not_before", ""), entry.get("not_after", "")))
    return names


def fetch_crtsh(domain, timeout):
    query = urllib.parse.quote(f"%.{domain}")
    return parse_crtsh(_get_json(CRTSH_URL.format(query=query), timeout))


def fetch_certspotter(domain, timeout):
    names, after = [], ""
    for _ in range(_MAX_PAGES):
        page = _get_json(CERTSPOTTER_URL.format(domain=domain, after=after), timeout)
        if not page:
            break
        names += parse_certspotter(page)
        after = f"&after={page[-1].get('id', '')}"
    return names


SOURCES = {"crt.sh": fetch_crtsh, "certspotter": fetch_certspotter}


# --- merging & resolving -----------------------------------------------------------
def merge(domain, results):
    """results: {source: [(raw name, not_before, not_after)]} -> sorted [Subdomain]."""
    found = {}
    for source, names in results.items():
        for raw, not_before, not_after in names:
            name, wildcard = clean_name(raw, domain)
            if name is None:
                continue
            sub = found.setdefault(name, Subdomain(name=name, wildcard=True))
            if source not in sub.sources:
                sub.sources.append(source)
            sub.wildcard = sub.wildcard and wildcard
            if not_before and (not sub.first_seen or not_before < sub.first_seen):
                sub.first_seen = not_before
            if not_after and (not sub.last_valid or not_after > sub.last_valid):
                sub.last_valid = not_after
    return sorted(found.values(), key=lambda s: (s.name.count("."), s.name))


def resolve(sub, server=None, timeout=3.0):
    """Fill in addresses / CNAME and classify. Uses DNS only; the host itself is not contacted."""
    try:
        answer = dnsclient.query(sub.name, "A", server, timeout)
        # For a chain a -> b -> c the name that matters (that could be taken over) is the last one.
        cnames = [r.value for r in answer.records if r.type == "CNAME"]
        sub.cname = cnames[-1] if cnames else ""
        sub.addresses = answer.values("A")
        if not sub.addresses and answer.rcode == "NOERROR":
            sub.addresses = dnsclient.query(sub.name, "AAAA", server, timeout).values("AAAA")
    except dnsclient.DnsError:
        sub.status = "lookup failed"
        return sub
    if sub.addresses:
        sub.status = "resolves"
    elif sub.cname:
        try:
            target = dnsclient.query(sub.cname, "A", server, timeout)
            sub.status = "dangling CNAME" if target.rcode == "NXDOMAIN" else "CNAME, no address"
        except dnsclient.DnsError:
            sub.status = "CNAME, no address"
    else:
        sub.status = "no record"
    return sub


def discover(domain, sources=tuple(SOURCES), timeout=45.0, resolve_names=False,
             dns_server=None, limit=500, workers=20):
    """Query CT sources in parallel, merge, and optionally resolve. Raises DiscoveryError
    only if every source failed."""
    domain = normalize_domain(domain)
    result = Discovery(domain=domain)
    collected = {}
    with ThreadPoolExecutor(max_workers=len(sources) or 1) as pool:
        futures = {source: pool.submit(SOURCES[source], domain, timeout) for source in sources}
        for source, future in futures.items():
            try:
                collected[source] = future.result()
            except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as error:
                reason = getattr(error, "reason", error)    # HTTPException: e.g. download cut off
                result.errors[source] = f"{type(error).__name__}: {reason}"
                logger.warning("subdomains: %s failed: %s", source, result.errors[source])
    if not collected:
        raise DiscoveryError("no CT source answered: " + "; ".join(f"{s}: {m}" for s, m in result.errors.items()))

    result.subdomains = merge(domain, collected)
    if len(result.subdomains) > limit:
        result.notes.append(f"{len(result.subdomains)} names found; only the first {limit} are kept (--limit)")
        result.subdomains = result.subdomains[:limit]
    if resolve_names and result.subdomains:
        from netshield.mailsec import resolver_rewrites_nxdomain   # avoid an import cycle
        with ThreadPoolExecutor(max_workers=max(1, min(workers, 50))) as pool:
            list(pool.map(lambda s: resolve(s, dns_server), result.subdomains))
        if resolver_rewrites_nxdomain(dns_server, record_type="A"):
            result.notes.append("your resolver invents answers for names that do not exist, so 'resolves' "
                                "and 'dangling CNAME' are unreliable; re-run with --server 1.1.1.1")
    return result


def report_lines(result, show_all=True):
    """[(role, text)] for the UI."""
    resolved = any(s.status for s in result.subdomains)
    lines = [("title", f"Subdomains of {result.domain} from Certificate Transparency "
                       f"({len(result.subdomains)} found)"), ("plain", "")]
    header = f"{'NAME':<45} {'CERT':<8} {'LAST VALID':<11}"
    lines.append(("title", header + (" DNS" if resolved else "")))
    for sub in result.subdomains:
        if not show_all and resolved and sub.status in ("no record", "lookup failed"):
            continue
        cert = "current" if sub.cert_current else "expired"
        text = f"{sub.name + (' (*)' if sub.wildcard else ''):<45} {cert:<8} {sub.last_valid[:10]:<11}"
        role = "ok" if sub.cert_current else "plain"
        if resolved:
            detail = ", ".join(sub.addresses[:2]) or (f"-> {sub.cname}" if sub.cname else "")
            text += f" {sub.status}" + (f" ({detail})" if detail else "")
            if sub.status == "dangling CNAME":
                role = "error"
            elif sub.status in ("no record", "lookup failed"):
                role = "plain"
        lines.append((role, text))
    lines.append(("plain", ""))
    if any(s.wildcard for s in result.subdomains):
        lines.append(("plain", "(*) only seen in a wildcard certificate"))
    dangling = [s.name for s in result.subdomains if s.status == "dangling CNAME"]
    if dangling:
        lines.append(("error", f"! {len(dangling)} dangling CNAME(s): possible subdomain takeover. Verify by "
                               "hand and report it; never claim the resource yourself."))
        lines.append(("plain", "  (a CNAME to an internal-only name also looks dangling from outside: "
                               "check with --server 1.1.1.1 before reporting)"))
    for source, message in result.errors.items():
        lines.append(("warn", f"! {source} failed: {message}"))
    for note in result.notes:
        lines.append(("warn", f"! {note}"))
    lines.append(("plain", "Finding a name is not permission to test it: check the programme's scope."))
    return lines
