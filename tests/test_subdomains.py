import json
import urllib.error
from datetime import datetime, timedelta, timezone

import pytest

from netshield import cli, dnsclient, subdomains as sd
from tests.dnsfake import fake_resolver

FUTURE = (datetime.now(timezone.utc) + timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%S")

CRTSH = [
    {"name_value": "www.shop.test\nshop.test", "common_name": "shop.test",
     "not_before": "2024-01-01T00:00:00", "not_after": "2024-04-01T00:00:00"},
    {"name_value": "*.api.shop.test\nAPI.shop.test", "common_name": "api.shop.test",
     "not_before": "2025-01-01T00:00:00", "not_after": FUTURE},
    {"name_value": "admin@shop.test\nevil.com\nfoo.notshop.test", "common_name": "bad entry",
     "not_before": "2025-01-01T00:00:00", "not_after": FUTURE},
    {"name_value": "*.dev.shop.test", "common_name": "*.dev.shop.test",
     "not_before": "2023-05-01T00:00:00", "not_after": "2023-08-01T00:00:00"},
]
CERTSPOTTER_PAGES = [
    [{"id": "1", "dns_names": ["shop.test", "mail.shop.test."], "not_before": "2022-06-01T00:00:00Z",
      "not_after": "2022-09-01T00:00:00Z"}],
    [{"id": "2", "dns_names": ["www.shop.test"], "not_before": "2025-06-01T00:00:00Z",
      "not_after": FUTURE + "Z"}],
    [],
]


# --- cleaning ---------------------------------------------------------------------
def test_normalize_domain():
    assert sd.normalize_domain(" https://Shop.TEST/login ") == "shop.test"
    assert sd.normalize_domain("türkiye.gov.tr") == "xn--trkiye-3ya.gov.tr"
    for bad in ("localhost", "", "a..b", "bad_.-x.test"):
        with pytest.raises(sd.DiscoveryError):
            sd.normalize_domain(bad)


@pytest.mark.parametrize("raw, expected", [
    ("www.shop.test", ("www.shop.test", False)),
    ("*.api.shop.test", ("api.shop.test", True)),
    ("WWW.Shop.Test.", ("www.shop.test", False)),
    ("shop.test", ("shop.test", False)),
    ("admin@shop.test", (None, False)),
    ("foo.notshop.test", (None, False)),          # suffix match must be on a label boundary
    ("evil.com", (None, False)),
    ("bad name.shop.test", (None, False)),
])
def test_clean_name(raw, expected):
    assert sd.clean_name(raw, "shop.test") == expected


def test_parsers():
    crt = sd.parse_crtsh(CRTSH)
    assert ("www.shop.test", "2024-01-01T00:00:00", "2024-04-01T00:00:00") in crt
    assert sd.parse_crtsh({"not": "a list"}) == []
    spot = sd.parse_certspotter(CERTSPOTTER_PAGES[0])
    assert spot == [("shop.test", "2022-06-01T00:00:00Z", "2022-09-01T00:00:00Z"),
                    ("mail.shop.test.", "2022-06-01T00:00:00Z", "2022-09-01T00:00:00Z")]


def test_merge():
    subs = sd.merge("shop.test", {"crt.sh": sd.parse_crtsh(CRTSH),
                                  "certspotter": sd.parse_certspotter(CERTSPOTTER_PAGES[0])})
    names = [s.name for s in subs]
    assert names == ["shop.test", "api.shop.test", "dev.shop.test", "mail.shop.test", "www.shop.test"]
    by_name = {s.name: s for s in subs}
    assert sorted(by_name["shop.test"].sources) == ["certspotter", "crt.sh"]
    assert by_name["shop.test"].first_seen.startswith("2022-06-01")     # earliest across sources
    assert by_name["dev.shop.test"].wildcard and not by_name["api.shop.test"].wildcard
    assert by_name["api.shop.test"].cert_current and not by_name["www.shop.test"].cert_current


# --- sources & discovery --------------------------------------------------------------
def test_certspotter_paging(monkeypatch):
    asked = []

    def fake_get(url, timeout):
        asked.append(url)
        return CERTSPOTTER_PAGES[len(asked) - 1]

    monkeypatch.setattr(sd, "_get_json", fake_get)
    names = sd.fetch_certspotter("shop.test", 5)
    assert [n for n, _, _ in names] == ["shop.test", "mail.shop.test.", "www.shop.test"]
    assert "&after=1" in asked[1] and "&after=2" in asked[2] and len(asked) == 3


@pytest.fixture
def fake_sources(monkeypatch):
    calls = {}

    def crtsh(domain, timeout):
        calls["crt.sh"] = domain
        return sd.parse_crtsh(CRTSH)

    def certspotter(domain, timeout):
        calls["certspotter"] = domain
        raise urllib.error.URLError("rate limited")

    monkeypatch.setitem(sd.SOURCES, "crt.sh", crtsh)
    monkeypatch.setitem(sd.SOURCES, "certspotter", certspotter)
    return calls


def test_one_failing_source_is_reported_not_fatal(fake_sources):
    result = sd.discover("shop.test")
    assert len(result.subdomains) == 4
    assert "rate limited" in result.errors["certspotter"]
    assert any("certspotter failed" in text for _role, text in sd.report_lines(result))


def test_all_sources_failing_raises(monkeypatch):
    def broken(domain, timeout):
        raise OSError("timed out")

    monkeypatch.setitem(sd.SOURCES, "crt.sh", broken)
    monkeypatch.setitem(sd.SOURCES, "certspotter", broken)
    with pytest.raises(sd.DiscoveryError, match="no CT source answered"):
        sd.discover("shop.test")


def test_limit_note(fake_sources):
    result = sd.discover("shop.test", sources=("crt.sh",), limit=2)
    assert len(result.subdomains) == 2 and "only the first 2" in result.notes[0]


# --- DNS resolution --------------------------------------------------------------------
RECORDS = {
    ("www.shop.test", "A"): ["192.0.2.10"],
    ("v6.shop.test", "AAAA"): ["2001:db8::10"],
}


def cname_resolver():
    base = fake_resolver(RECORDS, nxdomain={"gone.shop.test", "old-app.herokuapp.test"})

    def query(name, record_type="A", server=None, timeout=3.0, **kwargs):
        if name == "blog.shop.test":
            return dnsclient.Answer("NOERROR", [dnsclient.Record(name, "CNAME", 60, "old-app.herokuapp.test")], "fake")
        if name == "cdn.shop.test":
            return dnsclient.Answer("NOERROR", [dnsclient.Record(name, "CNAME", 60, "edge.cdn.test")], "fake")
        return base(name, record_type, server, timeout)

    return query


@pytest.mark.parametrize("name, status", [
    ("www.shop.test", "resolves"),
    ("v6.shop.test", "resolves"),                  # AAAA only
    ("gone.shop.test", "no record"),
    ("blog.shop.test", "dangling CNAME"),          # CNAME target does not exist
    ("cdn.shop.test", "CNAME, no address"),        # target exists, no A
])
def test_resolve_statuses(monkeypatch, name, status):
    monkeypatch.setattr(dnsclient, "query", cname_resolver())
    assert sd.resolve(sd.Subdomain(name)).status == status


def test_resolve_lookup_failure(monkeypatch):
    def down(*args, **kwargs):
        raise dnsclient.DnsError("no DNS server answered")

    monkeypatch.setattr(dnsclient, "query", down)
    assert sd.resolve(sd.Subdomain("x.shop.test")).status == "lookup failed"


def test_report_flags_dangling_and_live_filter(monkeypatch):
    monkeypatch.setattr(dnsclient, "query", cname_resolver())
    result = sd.Discovery(domain="shop.test", subdomains=[sd.resolve(sd.Subdomain(n)) for n in
                                                          ("www.shop.test", "gone.shop.test", "blog.shop.test")])
    lines = sd.report_lines(result)
    assert ("error", "! 1 dangling CNAME(s): possible subdomain takeover. Verify by hand and report it; "
                     "never claim the resource yourself.") in lines
    live = [text for _role, text in sd.report_lines(result, show_all=False)]
    assert not any(text.startswith("gone.shop.test") for text in live)


# --- CLI ------------------------------------------------------------------------------
def test_cli_subdomains_formats(fake_sources, capsys, tmp_path):
    assert cli.run(["subdomains", "shop.test", "--format", "txt"]) == 0
    assert capsys.readouterr().out.split() == ["shop.test", "api.shop.test", "dev.shop.test", "www.shop.test"]

    out = tmp_path / "subs.json"
    assert cli.run(["subdomains", "shop.test", "--format", "json", "-o", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["domain"] == "shop.test" and data["errors"]["certspotter"]
    assert {s["name"]: s["cert_current"] for s in data["subdomains"]}["api.shop.test"] is True

    assert cli.run(["subdomains", "shop.test"]) == 0
    assert "Subdomains of shop.test" in capsys.readouterr().out
    assert cli.run(["subdomains", "shop.test", "--sources", "google"]) == 1


def test_dangling_cname_chain_reports_the_last_target(monkeypatch):
    """a -> b -> c with only c missing: c is what could be taken over, not b."""
    chain = {"a.shop.test": [("a.shop.test", "b.cdn.test"), ("b.cdn.test", "c.cloudapp.test")],
             "b.cdn.test": [("b.cdn.test", "c.cloudapp.test")]}

    def query(name, record_type="A", server=None, timeout=3.0, **kwargs):
        records = [dnsclient.Record(n, "CNAME", 60, v) for n, v in chain.get(name, [])]
        return dnsclient.Answer("NXDOMAIN", records, "fake")

    monkeypatch.setattr(dnsclient, "query", query)
    sub = sd.resolve(sd.Subdomain("a.shop.test"))
    assert sub.status == "dangling CNAME" and sub.cname == "c.cloudapp.test"


def test_download_cut_off_counts_as_a_failed_source(monkeypatch):
    import http.client

    def cut_off(domain, timeout):
        raise http.client.IncompleteRead(b"[{", 5000)

    monkeypatch.setitem(sd.SOURCES, "crt.sh", cut_off)
    monkeypatch.setitem(sd.SOURCES, "certspotter", lambda domain, timeout: [("www." + domain, "", "")])
    result = sd.discover("shop.test")
    assert [s.name for s in result.subdomains] == ["www.shop.test"]
    assert "IncompleteRead" in result.errors["crt.sh"]
