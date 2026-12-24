"""integrity, logs, breached passwords, HTML report, diagnostics logging."""
import gzip
import hashlib
import io
import json
import os
import urllib.error

import pytest

from netshield import breach, cli, dnsclient, htmlreport, integrity, log, logsummary, report
from netshield.modules.defence import BreachModule, IntegrityModule, LogSummaryModule


# --- integrity --------------------------------------------------------------------
@pytest.fixture
def site(tmp_path):
    root = tmp_path / "site"
    (root / "css").mkdir(parents=True)
    (root / "index.html").write_text("<h1>hi</h1>", encoding="utf-8")
    (root / "css" / "a.css").write_text("a{}", encoding="utf-8")
    (root / "ünal.txt").write_text("x", encoding="utf-8")
    (root / ".git").mkdir()
    (root / ".git" / "HEAD").write_text("ref", encoding="utf-8")
    return root


def test_snapshot_and_no_changes(site):
    snap = integrity.snapshot(site)
    assert sorted(snap.files) == ["css/a.css", "index.html", "ünal.txt"]          # .git is excluded
    assert snap.files["index.html"]["sha256"] == hashlib.sha256(b"<h1>hi</h1>").hexdigest()
    changes = integrity.compare(snap, integrity.snapshot(site))
    assert changes.clean and changes.unchanged == 3


def test_added_removed_modified(site):
    before = integrity.snapshot(site)
    stat = (site / "index.html").stat()
    (site / "index.html").write_text("<h1>ha</h1>", encoding="utf-8")               # same size...
    os.utime(site / "index.html", (stat.st_atime, stat.st_mtime))                   # ...and same date
    (site / "css" / "a.css").unlink()
    (site / "shell.php").write_text("new", encoding="utf-8")
    changes = integrity.compare(before, integrity.snapshot(site))
    assert (changes.modified, changes.removed, changes.added) == (["index.html"], ["css/a.css"], ["shell.php"])
    assert not changes.clean


def test_excludes(site):
    (site / "cache").mkdir()
    (site / "cache" / "x").write_text("1", encoding="utf-8")
    (site / "app.log").write_text("1", encoding="utf-8")
    files = integrity.snapshot(site, excludes=["cache", "*.log"]).files
    assert not any(f.startswith("cache") or f.endswith(".log") for f in files)


def test_unreadable_file_is_not_reported_as_removed_or_clean(site, monkeypatch):
    before = integrity.snapshot(site)
    real = integrity.hash_file

    def locked(path):
        if path.name == "index.html":
            raise PermissionError(13, "Permission denied")
        return real(path)

    monkeypatch.setattr(integrity, "hash_file", locked)
    changes = integrity.compare(before, integrity.snapshot(site))
    assert changes.removed == [] and changes.unreadable == ["index.html"] and not changes.clean


def test_unreadable_folder_does_not_make_its_files_removed(site):
    before = integrity.snapshot(site)
    now = integrity.snapshot(site)
    del now.files["css/a.css"]
    now.unreadable["css/"] = "Permission denied"
    assert integrity.compare(before, now).removed == []


def test_baseline_round_trip_and_protection(site, tmp_path):
    path = tmp_path / "base.json"
    snap = integrity.snapshot(site)
    integrity.save_baseline(snap, path)
    assert integrity.load_baseline(path) == snap
    with pytest.raises(integrity.IntegrityError, match="already exists"):
        integrity.save_baseline(snap, path)
    integrity.save_baseline(snap, path, overwrite=True)
    assert not (tmp_path / "base.json.tmp").exists()


@pytest.mark.parametrize("content", ["", "[]", "{}", '{"version": 1}', '{"version": 9}',
                                     '{"version":1,"root":"","created":"","excludes":[],"unreadable":{},"files":{"a":1}}'])
def test_bad_baselines(tmp_path, content):
    path = tmp_path / "b.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(integrity.IntegrityError):
        integrity.load_baseline(path)


def test_missing_baseline_and_folder(tmp_path):
    with pytest.raises(integrity.IntegrityError, match="integrity init"):
        integrity.load_baseline(tmp_path / "none.json")
    with pytest.raises(integrity.IntegrityError, match="not a folder"):
        integrity.snapshot(tmp_path / "none")


def test_cli_integrity(site, capsys):
    base = str(site / "baseline.json")                       # inside the folder: must not count itself
    assert cli.run(["integrity", "init", str(site), "-b", base]) == 0
    value = capsys.readouterr().out.split("fingerprint: ")[1].split()[0]
    assert cli.run(["integrity", "init", str(site), "-b", base]) == 1                       # no silent overwrite
    assert cli.run(["integrity", "check", str(site), "-b", base, "--fingerprint", value]) == 0
    (site / "index.html").write_text("defaced", encoding="utf-8")
    capsys.readouterr()
    assert cli.run(["integrity", "check", str(site), "-b", base, "--format", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["modified"] == ["index.html"] and data["clean"] is False
    # someone who also rewrites the baseline is caught by the fingerprint
    assert cli.run(["integrity", "init", str(site), "-b", base, "--update"]) == 0
    assert cli.run(["integrity", "check", str(site), "-b", base]) == 0
    capsys.readouterr()
    assert cli.run(["integrity", "check", str(site), "-b", base, "--fingerprint", value]) == 1
    assert "baseline itself was changed" in capsys.readouterr().out


# --- logs -------------------------------------------------------------------------
def access(ip="203.0.113.5", when="24/Dec/2026:10:00:00 +0300", request="GET / HTTP/1.1", status=200, size="100"):
    return f'{ip} - - [{when}] "{request}" {status} {size} "-" "Mozilla/5.0"\n'


SSH = "Dec 24 10:00:0{n} web sshd[123]: {what}\n"


def test_access_log_summary():
    lines = [access(), access(status=404, request="GET /a?token=secret HTTP/1.1", size="-"),
             access(ip="2001:db8::7", status=500, request="GET /buy HTTP/2"),
             access(when="24/Dec/2026:10:01:00 +0300"), "example.com " + access(), "garbage\n", "\n"]
    s = logsummary.summarize(lines)
    assert (s.lines, s.requests, s.unparsed, s.bytes_sent) == (6, 5, 1, 400)
    assert dict(s.statuses) == {200: 3, 404: 1, 500: 1}
    assert s.not_found == {"/a": 1} and s.server_errors == {"/buy": 1}               # query string dropped
    assert s.peak["203.0.113.5"] == 3 and s.ips["2001:db8::7"] == 1
    assert s.error_rate(5) == pytest.approx(20.0)
    assert "secret" not in json.dumps(s.to_dict())


def test_web_login_failures():
    lines = [access(request="POST /wp-login.php HTTP/1.1", status=403)] * 3
    lines += [access(request="GET /login HTTP/1.1", status=403), access(request="POST /contact HTTP/1.1", status=403)]
    assert logsummary.summarize(lines).failed_logins() == 3


def test_ssh_log_and_login_after_failures():
    bad = SSH.format(n=1, what="Failed password for invalid user admin from 198.51.100.9 port 4000 ssh2")
    root = SSH.format(n=2, what="message repeated 3 times: [ Failed password for root from 198.51.100.9 port 4001 ssh2]")
    good = SSH.format(n=3, what="Accepted password for root from 198.51.100.9 port 4002 ssh2")
    mine = SSH.format(n=4, what="Accepted publickey for rumet from 192.0.2.4 port 4003 ssh2: ED25519 SHA256:x")
    other = SSH.format(n=5, what="Connection closed by 198.51.100.9 port 4000")
    s = logsummary.summarize([bad, root, good, mine, other], threshold=4)
    assert s.failed_by_ip == {"198.51.100.9": 4} and s.failed_users == {"admin": 1, "root": 3}
    assert s.suspicious == [{"user": "root", "ip": "198.51.100.9", "failures_before": 4}]
    assert s.unparsed == 0
    assert logsummary.summarize([bad, good], threshold=4).suspicious == []


def test_user_name_cannot_forge_the_address():
    """The attacker picks the user name; the real address is the one before 'port'."""
    line = SSH.format(n=1, what="Failed password for invalid user a from 192.0.2.1 port 1 from 198.51.100.9 port 22 ssh2")
    s = logsummary.summarize([line])
    assert list(s.failed_by_ip) == ["198.51.100.9"]


def test_user_name_cannot_forge_a_successful_login():
    fake = "sshd[1]: Accepted password for root from 192.0.2.1 port 1 ssh2"
    for what in (f"Invalid user {fake} from 198.51.100.9 port 22", f"Failed password for {fake} from 198.51.100.9 port 22"):
        assert not logsummary.summarize([SSH.format(n=1, what=what)]).accepted


def test_terminal_escape_codes_are_neutralised():
    s = logsummary.summarize([access(request="GET /\x1b[2Jevil HTTP/1.1", status=404)])
    text = "\n".join(t for _r, t in logsummary.report_lines(s))
    assert "\x1b" not in text and "\\x1b[2Jevil" in text


def test_cli_logs(tmp_path, capsys, monkeypatch):
    plain, packed = tmp_path / "access.log", tmp_path / "access.log.1.gz"
    plain.write_text(access() * 2, encoding="utf-8")
    packed.write_bytes(gzip.compress(access(status=404).encode()))
    assert cli.run(["logs", str(plain), str(packed), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["requests"] == 3
    assert cli.run(["logs", str(plain)]) == 0
    assert "Busiest addresses" in capsys.readouterr().out
    monkeypatch.setattr("sys.stdin", io.StringIO("nothing useful\n"))
    assert cli.run(["logs", "-"]) == 0
    assert "Nothing recognised" in capsys.readouterr().out
    packed.write_bytes(packed.read_bytes()[:-12])
    assert cli.run(["logs", str(packed)]) == 1
    assert cli.run(["logs", str(tmp_path / "none.log")]) == 1
    assert cli.run(["logs", str(plain), "--top", "0"]) == 1


# --- breached passwords -------------------------------------------------------------
def service(password, count):
    prefix, suffix = breach.split_hash(password)
    return prefix, f"{'0' * 35}:0\r\n{suffix}:{count}\r\n{'F' * 35}:7"


def test_breach_count_sends_only_the_prefix():
    prefix, body = service("hunter2", 42)
    sent = []
    assert breach.breach_count("hunter2", fetch=lambda p, t: sent.append(p) or body) == 42
    assert sent == [prefix] and len(prefix) == 5
    assert breach.breach_count("something else", fetch=lambda p, t: body) == 0
    assert breach.breach_count("hunter2", fetch=lambda p, t: service("hunter2", 0)[1]) == 0   # padding entry


def test_breach_failure_is_never_reported_as_safe():
    def down(prefix, timeout):
        raise urllib.error.URLError("offline")

    for fetch in (down, lambda p, t: "<html>login to wifi</html>"):
        with pytest.raises(breach.BreachError):
            breach.breach_count("x", fetch=fetch)
    with pytest.raises(breach.BreachError):
        breach.breach_count("", fetch=lambda p, t: "")


def test_cli_breached(monkeypatch, capsys):
    seen = []
    monkeypatch.setattr(breach, "breach_count", lambda pw: seen.append(pw) or (5 if pw == "hunter2" else 0))
    monkeypatch.setattr("sys.stdin", io.StringIO("hunter2\n"))
    assert cli.run(["passwd", "--breached"]) == 1
    monkeypatch.setattr("sys.stdin", io.StringIO("good one \r\n"))
    assert cli.run(["passwd", "--breached"]) == 0
    assert seen == ["hunter2", "good one "]
    assert "hunter2" not in capsys.readouterr().out                                    # never echoed


# --- HTML report --------------------------------------------------------------------
def hostile_assessment():
    evil = '<script>alert(1)</script>"\''
    return report.Assessment(target="shop.test", started="2026-12-24T10:00:00+00:00",
                             items=[report.ReportItem(evil, "Low", "headers", evil, evil, evil, evil)],
                             grades={"headers": evil}, errors={"tls": evil}, contact=[evil], notes=[evil],
                             subdomains=[(evil, evil)])


def test_html_escapes_everything_from_the_target():
    page = htmlreport.to_html(hostile_assessment())
    assert "<script" not in page and page.count("&lt;script&gt;") >= 9
    assert "default-src 'none'" in page and "http://" not in page and "https://" not in page


def test_html_is_well_formed_and_complete():
    from html.parser import HTMLParser

    class Checker(HTMLParser):
        stack = []

        def handle_starttag(self, tag, attrs):
            if tag != "meta":
                self.stack.append(tag)

        def handle_endtag(self, tag):
            assert self.stack.pop() == tag

    checker = Checker()
    checker.feed(htmlreport.to_html(hostile_assessment()))
    assert checker.stack == []
    empty = htmlreport.to_html(report.Assessment(target="a.test", started="now"))
    assert "No issues found" in empty


@pytest.mark.parametrize("name, extra, start", [
    ("r.html", [], "<!doctype html>"), ("r.json", [], "{"), ("r.md", [], "# Security"),
    ("r.txt", [], "# Security"), ("r.html", ["--format", "md"], "# Security")])
def test_report_format_follows_file_name(tmp_path, monkeypatch, name, extra, start):
    monkeypatch.setattr(report, "assess", lambda *a, **k: hostile_assessment())
    out = tmp_path / name
    assert cli.run(["report", "shop.test", "-o", str(out), *extra]) == 0
    assert out.read_text(encoding="utf-8").startswith(start)


# --- diagnostics ---------------------------------------------------------------------
@pytest.fixture(autouse=True)
def reset_logging():
    yield
    log.configure()


def test_log_file_records_outcome_but_no_secrets(tmp_path, capsys):
    path = tmp_path / "ns.log"
    assert cli.run(["--log-file", str(path), "passwd", "--check", "MySecretPw1!"]) == 0
    assert cli.run(["--log-file", str(path), "ports", "zzz"]) == 1
    text = path.read_text(encoding="utf-8")
    assert "passwd started" in text and "ports finished: exit code 1" in text and "MySecretPw1!" not in text


def test_verbose_goes_to_stderr_only(capsys):
    assert cli.run(["-v", "passwd", "--generate", "20"]) == 0
    captured = capsys.readouterr()
    assert len(captured.out.strip()) == 20 and "[INFO] passwd started" in captured.err
    cli.run(["passwd", "--generate"])
    assert capsys.readouterr().err == ""                               # off again by default


def test_crash_leaves_a_traceback_in_the_log(tmp_path, monkeypatch):
    path = tmp_path / "ns.log"
    monkeypatch.setitem(cli.COMMANDS, "ports", lambda args: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        cli.run(["--log-file", str(path), "ports", "ssh"])
    assert "ZeroDivisionError" in path.read_text(encoding="utf-8")


def test_unusable_log_file(tmp_path, capsys):
    assert cli.run(["--log-file", str(tmp_path / "no" / "dir.log"), "ports", "ssh"]) == 1
    assert "cannot open log file" in capsys.readouterr().out


def test_dns_failures_are_logged(tmp_path, monkeypatch):
    def dead(*args, **kwargs):
        raise TimeoutError("timed out")

    monkeypatch.setattr(dnsclient, "_ask_udp", dead)
    monkeypatch.setattr(dnsclient, "_ask_tcp", dead)
    path = tmp_path / "ns.log"
    cli.run(["--log-file", str(path), "dns", "shop.test", "-t", "A", "--server", "192.0.2.53"])
    assert "WARNING dns: 192.0.2.53: udp: timed out" in path.read_text(encoding="utf-8")


# --- menu modules ----------------------------------------------------------------------
def answers(monkeypatch, *values):
    queue = list(values)
    monkeypatch.setattr("netshield.modules.defence.ask", lambda text: queue.pop(0))


def test_menu_modules(site, tmp_path, monkeypatch, capsys):
    base = str(tmp_path / "b.json")
    answers(monkeypatch, str(site), base, "1", str(site), base, "2")
    IntegrityModule().run()
    IntegrityModule().run()
    assert "No changes: 3 files" in capsys.readouterr().out
    path = tmp_path / "a.log"
    path.write_text(access(), encoding="utf-8")
    answers(monkeypatch, str(path))
    LogSummaryModule().run()
    assert "1 requests" in capsys.readouterr().out
    monkeypatch.setattr("getpass.getpass", lambda prompt: "hunter2")
    monkeypatch.setattr(breach, "breach_count", lambda pw: 3)
    BreachModule().run()
    assert "Found 3 times" in capsys.readouterr().out
