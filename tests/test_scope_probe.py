import http.server
import io
import json
import ssl
import threading
import time
from pathlib import Path

import pytest

from netshield import cli, probe, scope as sc, subdomains

DATA = Path(__file__).parent / "data"

SCOPE_TEXT = """# test programme
in:  *.shop.test
in:  shop.test           # apex
in:  https://app.partner.test/*
in:  203.0.113.0/24
in:  2001:db8:1::/48
out: admin.shop.test
out: *.corp.shop.test
out: 203.0.113.66
header: X-Bug-Bounty: tester
rate: 7.5
"""


@pytest.fixture
def program():
    return sc.parse_scope(SCOPE_TEXT, source="test.scope")


# --- scope parsing ---------------------------------------------------------------
def test_parse_scope(program):
    assert [r.pattern for r in program.include] == ["*.shop.test", "shop.test", "app.partner.test",
                                                    "203.0.113.0/24", "2001:db8:1::/48"]
    assert [r.pattern for r in program.exclude] == ["admin.shop.test", "*.corp.shop.test", "203.0.113.66"]
    assert program.headers == {"X-Bug-Bounty": "tester"} and program.rate == 7.5


@pytest.mark.parametrize("text, message", [
    ("out: a.test", "no 'in:' rules"),
    ("in: *", "too broad"),
    ("in: *.*.test", "too broad"),
    ("in: api.*.shop.test", "leading"),
    ("in: shop*.test", "leading"),
    ("in: a.test\nfoo: bar", "unknown key"),
    ("in: a.test\nrate: fast", "rate must be a number"),
    ("in: a.test\nrate: 0", "between 0 and 100"),
    ("in: a.test\nheader: novalue", "Name: value"),
    ("just text", "expected"),
])
def test_bad_scope_files(text, message):
    with pytest.raises(sc.ScopeError, match=message):
        sc.parse_scope(text)


# --- scope matching -------------------------------------------------------------
@pytest.mark.parametrize("target, allowed", [
    ("shop.test", True),
    ("www.shop.test", True),
    ("a.b.c.shop.test", True),                 # wildcard covers any depth
    ("https://API.Shop.test/v1/users?id=1", True),
    ("api.shop.test:8443", True),
    ("admin.shop.test", False),                # out wins over *.shop.test
    ("vpn.corp.shop.test", False),
    ("evilshop.test", False),                  # not a subdomain
    ("shop.test.evil.com", False),
    ("app.partner.test", True),
    ("other.partner.test", False),
    ("203.0.113.10", True),
    ("203.0.113.66", False),
    ("198.51.100.1", False),
    ("[2001:db8:1::5]:443", True),
    ("2001:db8:2::5", False),
])
def test_scope_matching(program, target, allowed):
    assert program.allows(target) is allowed


def test_resolved_ip_out_of_scope_wins(program):
    """A name that is in scope but resolves to an excluded IP is refused."""
    assert program.allows("www.shop.test", ip="203.0.113.10")
    allowed, reason = program.check("www.shop.test", ip="203.0.113.66")
    assert not allowed and "203.0.113.66" in reason


def test_require_raises_value_error(program):
    with pytest.raises(ValueError, match="refusing to contact admin.shop.test"):
        program.require("https://admin.shop.test/")


def test_load_scope_errors(tmp_path):
    with pytest.raises(sc.ScopeError, match="not found"):
        sc.load_scope(tmp_path / "missing.scope")
    good = tmp_path / "p.scope"
    good.write_text(sc.TEMPLATE, encoding="utf-8")
    assert sc.load_scope(good).allows("www.example.com")


# --- probe helpers ----------------------------------------------------------------
def test_fingerprint():
    headers = [("Server", "nginx/1.18.0 (Ubuntu)"), ("X-Powered-By", "PHP/8.1.2"),
               ("Set-Cookie", "PHPSESSID=1; path=/"), ("Set-Cookie", "laravel_session=x"), ("CF-RAY", "abc")]
    body = b"<meta name=\"generator\" content=\"WordPress 6.4\"> /wp-content/themes"
    tech = probe.fingerprint(headers, body)
    assert tech[:2] == ["nginx 1.18.0", "PHP 8.1.2"]
    assert {"Laravel", "Cloudflare", "WordPress 6.4"} <= set(tech)
    assert "WordPress" not in tech and "PHP" not in tech        # the versioned entry is enough


def test_page_title():
    assert probe.page_title(b"<html><TITLE lang='en'>\n  Admin &amp;\n Login </TITLE>") == "Admin & Login"
    assert probe.page_title(b"<html>no title</html>") == ""


@pytest.mark.parametrize("targets, expected", [
    (["shop.test"], ["https://shop.test/", "http://shop.test/"]),
    (["shop.test:8080"], ["http://shop.test:8080/"]),
    (["shop.test:8443"], ["https://shop.test:8443/"]),
    (["https://shop.test/login?x=1"], ["https://shop.test/login?x=1"]),
    (["2001:db8::1"], ["https://[2001:db8::1]/", "http://[2001:db8::1]/"]),
    (["# comment", "", "shop.test", "https://shop.test/"], ["https://shop.test/", "http://shop.test/"]),
])
def test_targets_to_urls(targets, expected):
    assert probe.targets_to_urls(targets) == expected


def test_targets_with_extra_ports():
    assert probe.targets_to_urls(["shop.test"], ports=(443, 8080)) == ["https://shop.test/", "http://shop.test:8080/"]


def test_rate_limiter_spaces_requests():
    limiter = probe.RateLimiter(50)
    start = time.monotonic()
    for _ in range(11):
        limiter.wait()
    assert time.monotonic() - start >= 0.19        # 10 intervals of 20 ms


# --- probing local servers ----------------------------------------------------------
class LabServer:
    def __init__(self, tls=False):
        self.requests = []
        lab = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def version_string(self):
                return "nginx/1.18.0"

            def do_GET(self):
                lab.requests.append((self.path, dict(self.headers)))
                if self.path == "/old":
                    self.send_response(301)
                    self.send_header("Location", "https://out-of-scope.example/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = b"<title>Shop Admin</title><body>/wp-content/</body>"
                self.send_response(200)
                self.send_header("Set-Cookie", "PHPSESSID=1")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(DATA / "localhost.pem", DATA / "localhost.key")
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.url = f"{'https' if tls else 'http'}://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def lab():
    servers = []

    def start(tls=False):
        server = LabServer(tls)
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.close()


def test_probe_url_reads_status_title_tech(lab):
    server = lab()
    result = probe.probe_url(server.url + "/", {"X-Bug-Bounty": "tester"})
    assert (result.status, result.title, result.server) == (200, "Shop Admin", "nginx/1.18.0")
    assert {"nginx 1.18.0", "PHP", "WordPress"} <= set(result.tech) and result.length > 0
    path, headers = server.requests[0]
    assert headers["X-Bug-Bounty"] == "tester" and headers["User-Agent"] == "NetShield-CLI"  # generic, no identity
    assert result.cert_valid is None


def test_redirect_is_recorded_not_followed(lab):
    server = lab()
    result = probe.probe_url(server.url + "/old")
    assert result.status == 301 and result.location == "https://out-of-scope.example/"
    assert [path for path, _ in server.requests] == ["/old"]       # exactly one request, nothing followed


def test_self_signed_https_is_flagged(lab):
    server = lab(tls=True)
    result = probe.probe_url(server.url + "/")
    assert result.status == 200 and result.cert_valid is False
    assert len(server.requests) == 1                               # the failed handshake sent no HTTP request


def test_unreachable_host(closed_udp_port):
    result = probe.probe_url(f"http://127.0.0.1:{closed_udp_port}/", timeout=3)
    assert not result.alive and result.error


def test_probe_many_never_contacts_out_of_scope_hosts(lab):
    server = lab()
    program = sc.parse_scope(f"in: 127.0.0.1\nout: 127.0.0.2\nheader: X-Bug-Bounty: h1-user\nrate: 50")
    results, skipped = probe.probe_many([server.url + "/", f"http://127.0.0.2:{server.port}/"], scope=program)
    assert [r.url for r in results] == [server.url + "/"]
    assert skipped[0][0] == f"http://127.0.0.2:{server.port}/" and "OUT of scope" in skipped[0][1]
    assert len(server.requests) == 1 and server.requests[0][1]["X-Bug-Bounty"] == "h1-user"
    lines = [text for _role, text in probe.report_lines(results, skipped)]
    assert any("1 skipped as out of scope" in line for line in lines)


# --- CLI ----------------------------------------------------------------------------
def test_cli_probe_with_scope_txt_and_json(lab, tmp_path, capsys):
    server = lab()
    scope_file = tmp_path / "p.scope"
    scope_file.write_text("in: 127.0.0.1\nrate: 50\n", encoding="utf-8")
    assert cli.run(["probe", server.url + "/", "--scope", str(scope_file), "--format", "txt"]) == 0
    assert capsys.readouterr().out.strip() == server.url + "/"
    assert cli.run(["probe", server.url + "/old", "--scope", str(scope_file), "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["results"][0]["status"] == 301 and data["results"][0]["alive"] is True


def test_cli_probe_list_file_and_stdin(lab, tmp_path, monkeypatch, capsys):
    server = lab()
    listing = tmp_path / "hosts.txt"
    listing.write_text(f"# targets\n{server.url}/\n", encoding="utf-8")
    assert cli.run(["probe", "-l", str(listing), "--format", "txt"]) == 0      # loopback: no prompt
    assert server.url in capsys.readouterr().out
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{server.url}/\n"))
    assert cli.run(["probe", "-l", "-", "--format", "txt"]) == 0
    assert server.url in capsys.readouterr().out


def test_cli_probe_without_scope_asks_for_external_hosts(monkeypatch):
    def no_answer(prompt=""):
        raise EOFError

    monkeypatch.setattr("builtins.input", no_answer)
    called = []
    monkeypatch.setattr(probe, "probe_many", lambda *a, **k: called.append(1) or ([], []))
    assert cli.run(["probe", "shop.test"]) == 1 and called == []      # refused before any request
    assert cli.run(["probe", "shop.test", "--yes"]) == 0 and called == [1]


def test_cli_probe_errors():
    assert cli.run(["probe"]) == 1                                       # no targets
    assert cli.run(["probe", "127.0.0.1", "-H", "broken"]) == 1


def test_cli_scope_init_and_check(tmp_path, capsys):
    path = tmp_path / "program.scope"
    assert cli.run(["scope", "init", str(path)]) == 0 and path.exists()
    assert cli.run(["scope", "init", str(path)]) == 1                    # never overwrites
    assert cli.run(["scope", "check", str(path), "www.example.com"]) == 0
    assert cli.run(["scope", "check", str(path), "www.example.com", "admin.example.com"]) == 1
    out = capsys.readouterr().out
    assert "OUT  admin.example.com" in out


@pytest.mark.parametrize("argv", [
    ["scan", "127.0.0.2", "-p", "80"],
    ["tls", "127.0.0.2:443"],
    ["headers", "http://127.0.0.2/"],
    ["report", "outside.test"],
    ["discover", "127.0.0.0/30"],          # 127.0.0.2 is inside the range but out of scope
])
def test_every_target_command_refuses_out_of_scope(argv, tmp_path, monkeypatch):
    scope_file = tmp_path / "p.scope"
    scope_file.write_text("in: 127.0.0.1\nout: 127.0.0.2\n", encoding="utf-8")
    from netshield import report, scanning, webaudit
    contacted = []
    monkeypatch.setattr(scanning, "scan_ports", lambda *a, **k: contacted.append("scan") or [])
    monkeypatch.setattr(scanning, "tls_info", lambda *a, **k: contacted.append("tls") or {})
    monkeypatch.setattr(scanning, "discover_hosts", lambda *a, **k: contacted.append("discover") or [])
    monkeypatch.setattr(webaudit, "audit_url", lambda *a, **k: contacted.append("headers"))
    monkeypatch.setattr(report, "assess", lambda *a, **k: contacted.append("report"))
    assert cli.run(argv + ["--scope", str(scope_file)]) == 1
    assert contacted == []


def test_scope_counts_as_authorisation_for_scan(tmp_path, monkeypatch):
    scope_file = tmp_path / "p.scope"
    scope_file.write_text("in: 192.0.2.10\n", encoding="utf-8")
    from netshield import scanning
    monkeypatch.setattr(scanning, "check_route", lambda ip: None)
    monkeypatch.setattr(scanning, "scan_ports", lambda *a, **k: [])
    monkeypatch.setattr("builtins.input", lambda prompt="": pytest.fail("must not ask when a scope file is given"))
    assert cli.run(["scan", "192.0.2.10", "-p", "80", "--scope", str(scope_file)]) == 0


def test_subdomains_scope_filters_results(tmp_path, monkeypatch, capsys):
    scope_file = tmp_path / "p.scope"
    scope_file.write_text("in: *.shop.test\nout: admin.shop.test\n", encoding="utf-8")
    monkeypatch.setitem(subdomains.SOURCES, "crt.sh", lambda d, t: [(n, "", "") for n in
                                                                  ("www.shop.test", "admin.shop.test", "shop.test")])
    monkeypatch.setitem(subdomains.SOURCES, "certspotter", lambda d, t: [])
    assert cli.run(["subdomains", "shop.test", "--scope", str(scope_file), "--format", "txt"]) == 0
    assert capsys.readouterr().out.split() == ["www.shop.test"]


# --- review fixes: IP rules through names, rate, header, paths, bad input ---------------
def fake_dns(table):
    return lambda host: table.get(host, [])


def test_out_ip_cannot_be_bypassed_through_a_name(program):
    resolve = fake_dns({"www.shop.test": ["203.0.113.10"], "cdn.shop.test": ["203.0.113.10", "203.0.113.66"],
                        "other.test": ["203.0.113.20"], "mixed.test": ["203.0.113.20", "198.51.100.9"]})
    assert program.check_resolved("www.shop.test", resolve)[0]
    allowed, reason = program.check_resolved("cdn.shop.test", resolve)       # ONE address is excluded
    assert not allowed and "203.0.113.66" in reason
    assert program.check_resolved("other.test", resolve)[0]                  # in scope through its IP
    assert not program.check_resolved("mixed.test", resolve)[0]              # one IP outside every rule
    assert not program.check_resolved("nxdomain.shop.test", resolve)[0]      # cannot verify -> refuse
    assert program.check_resolved("203.0.113.10", resolve)[0]


def test_names_are_not_resolved_without_ip_rules():
    names_only = sc.parse_scope("in: *.shop.test")
    assert not names_only.has_ip_rules
    assert names_only.check_resolved("www.shop.test", resolve=lambda host: pytest.fail("must not resolve"))[0]


def test_probe_many_refuses_name_resolving_to_excluded_ip(lab):
    server = lab()
    program = sc.parse_scope("in: *.shop.test\nin: 127.0.0.0/8\nout: 127.0.0.1\nrate: 50")
    results, skipped = probe.probe_many([f"http://app.shop.test:{server.port}/"], scope=program,
                                        resolve=fake_dns({"app.shop.test": ["127.0.0.1"]}))
    assert results == [] and "127.0.0.1" in skipped[0][1] and server.requests == []


def test_probe_rate_limit_spaces_real_requests(lab):
    server = lab()
    stamps = []
    original = probe._request

    def timed(*args, **kwargs):
        stamps.append(time.monotonic())
        return original(*args, **kwargs)

    program = sc.parse_scope("in: 127.0.0.1\nrate: 10")
    import unittest.mock
    with unittest.mock.patch.object(probe, "_request", timed):
        probe.probe_many([f"{server.url}/a", f"{server.url}/b", f"{server.url}/c", f"{server.url}/d"],
                         scope=program, rate=1000, workers=4)      # 1000/s asked, scope says 10/s
    gaps = [b - a for a, b in zip(sorted(stamps), sorted(stamps)[1:])]
    assert len(stamps) == 4 and min(gaps) >= 0.08


def test_scan_ports_rate_limit(monkeypatch):
    from netshield import scanning
    stamps = []
    monkeypatch.setattr(scanning, "probe_port", lambda *a, **k: stamps.append(time.monotonic()) or
                        scanning.PortResult(port=a[1], state=scanning.CLOSED))
    scanning.scan_ports("127.0.0.1", [1, 2, 3, 4, 5], workers=5, rate=20)
    assert time.monotonic() - min(stamps) >= 0 and max(stamps) - min(stamps) >= 0.19


def test_effective_rate(capsys):
    program = sc.parse_scope("in: a.test\nrate: 5")
    assert cli._effective_rate(None, None) is None and cli._effective_rate(9, None) == 9
    assert cli._effective_rate(None, program) == 5 and cli._effective_rate(2, program) == 2
    assert cli._effective_rate(50, program) == 5 and "lowered to the scope file's limit" in capsys.readouterr().out


def test_headers_command_sends_programme_header(lab, tmp_path):
    server = lab()
    scope_file = tmp_path / "p.scope"
    scope_file.write_text("in: 127.0.0.1\nheader: X-Bug-Bounty: h1-tester\n", encoding="utf-8")
    assert cli.run(["headers", server.url + "/", "--scope", str(scope_file)]) == 0
    assert server.requests[0][1]["X-Bug-Bounty"] == "h1-tester"


def test_report_and_disclosure_pass_the_header(monkeypatch, tmp_path):
    from netshield import disclosure, report
    scope_file = tmp_path / "p.scope"
    scope_file.write_text("in: shop.test\nheader: X-Bug-Bounty: h1-tester\n", encoding="utf-8")
    seen = {}

    def fake_assess(domain, headers=None, **kwargs):
        seen["report"] = headers
        return report.Assessment(target=domain, started="now")

    def fake_find(domain, timeout=10.0, headers=None):
        seen["disclosure"] = headers
        return None

    monkeypatch.setattr(report, "assess", fake_assess)
    monkeypatch.setattr(disclosure, "find_security_txt", fake_find)
    cli.run(["report", "shop.test", "--scope", str(scope_file)])
    cli.run(["disclosure", "shop.test", "--scope", str(scope_file)])
    assert seen == {"report": {"X-Bug-Bounty": "h1-tester"}, "disclosure": {"X-Bug-Bounty": "h1-tester"}}


@pytest.mark.parametrize("argv", [["headers", "http://app.shop.test/"], ["report", "app.shop.test"],
                                  ["disclosure", "app.shop.test"]])
def test_name_commands_refuse_excluded_ip(argv, tmp_path, monkeypatch):
    from netshield import disclosure, report, webaudit
    scope_file = tmp_path / "p.scope"
    scope_file.write_text("in: *.shop.test\nout: 203.0.113.66\n", encoding="utf-8")
    monkeypatch.setattr(sc, "resolve_all", fake_dns({"app.shop.test": ["203.0.113.66"]}))
    contacted = []
    monkeypatch.setattr(webaudit, "audit_url", lambda *a, **k: contacted.append(1))
    monkeypatch.setattr(report, "assess", lambda *a, **k: contacted.append(1))
    monkeypatch.setattr(disclosure, "find_security_txt", lambda *a, **k: contacted.append(1))
    assert cli.run(argv + ["--scope", str(scope_file)]) == 1 and contacted == []


@pytest.mark.parametrize("rule", ["in: https://shop.test/app/*", "in: shop.test/admin", "out: https://shop.test/api"])
def test_path_rules_are_rejected_not_widened(rule):
    with pytest.raises(sc.ScopeError, match="limits a path"):
        sc.parse_scope(rule if rule.startswith("in") else "in: shop.test\n" + rule)


@pytest.mark.parametrize("rule", ["in: https://shop.test/*", "in: https://shop.test/", "in: 10.0.0.0/8",
                                  "in: 2001:db8::/32"])
def test_host_wide_rules_and_prefixes_are_fine(rule):
    assert sc.parse_scope(rule).include


def test_bad_target_does_not_abort_the_run(lab):
    server = lab()
    results, skipped = probe.probe_many(["shop.test:notaport", server.url + "/"], rate=50)
    assert [r.url for r in results] == [server.url + "/"] and results[0].alive
    assert skipped[0][0] == "shop.test:notaport" and "invalid target" in skipped[0][1]


def test_probe_url_with_bad_port_is_an_error_not_an_exception():
    assert "invalid URL" in probe.probe_url("http://shop.test:abc/").error


def test_scope_and_recon_files_are_git_ignored(tmp_path):
    import subprocess
    root = Path(__file__).resolve().parents[1]
    for name in ("acme.scope", "recon/hosts.txt", "app.acme.com-report.md"):
        assert subprocess.run(["git", "check-ignore", "-q", name], cwd=root).returncode == 0, name
