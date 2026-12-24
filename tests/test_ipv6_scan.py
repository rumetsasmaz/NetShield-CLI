"""IPv6 scanning and discovery, tested on the IPv6 loopback (::1) only."""
import json
import socket
import ssl
import threading
from pathlib import Path

import pytest

from netshield import cli, dnsclient, scanning as sc

DATA = Path(__file__).parent / "data"

pytestmark = pytest.mark.skipif(not socket.has_ipv6, reason="no IPv6 support in this Python")


def v6_listener(handler):
    server = socket.socket(socket.AF_INET6)
    server.bind(("::1", 0))
    server.listen(5)

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            handler(conn)

    threading.Thread(target=serve, daemon=True).start()
    return server


@pytest.fixture
def ssh6():
    def greet(conn):
        conn.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        conn.close()

    server = v6_listener(greet)
    yield server.getsockname()[1]
    server.close()


@pytest.fixture
def closed6():
    probe = socket.socket(socket.AF_INET6)
    probe.bind(("::1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


# --- resolving --------------------------------------------------------------------
@pytest.mark.parametrize("target, family, expected", [
    ("::1", None, "::1"), ("[::1]", None, "::1"), ("::1", 6, "::1"),
    ("127.0.0.1", 4, "127.0.0.1"), ("2001:0db8:0000::0001", None, "2001:db8::1"),   # normalised
])
def test_resolve_literals(target, family, expected):
    assert sc.resolve_target(target, family) == expected


@pytest.mark.parametrize("target, family", [("::1", 4), ("127.0.0.1", 6)])
def test_family_mismatch_is_an_error(target, family):
    with pytest.raises(ValueError, match="was requested"):
        sc.resolve_target(target, family)


def test_hostnames_prefer_ipv4_but_fall_back_to_ipv6(monkeypatch):
    table = {socket.AF_INET: [], socket.AF_INET6: [(socket.AF_INET6, 1, 6, "", ("2001:db8::5", 0, 0, 0))]}

    def fake_getaddrinfo(host, port, family=0, kind=0):
        if not table[family]:
            raise socket.gaierror("no address")
        return table[family]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    assert sc.resolve_target("v6only.test") == "2001:db8::5"
    table[socket.AF_INET] = [(socket.AF_INET, 1, 6, "", ("192.0.2.7", 0))]
    assert sc.resolve_target("both.test") == "192.0.2.7"
    assert sc.resolve_target("both.test", 6) == "2001:db8::5"


def test_ipv6_falls_back_to_own_dns_client(monkeypatch):
    """Windows returns no AAAA when the machine has no IPv6 connectivity."""
    def no_os_answer(*args, **kwargs):
        raise socket.gaierror("no address")

    monkeypatch.setattr(socket, "getaddrinfo", no_os_answer)
    monkeypatch.setattr(dnsclient, "query", lambda name, record_type="A", *a, **k: dnsclient.Answer(
        "NOERROR", [dnsclient.Record(name, "AAAA", 60, "2001:db8::9")], "fake"))
    assert sc.resolve_target("example.test", 6) == "2001:db8::9"


@pytest.mark.parametrize("text, expected", [
    ("example.com", ("example.com", 443)), ("example.com:8443", ("example.com", 8443)),
    ("[2001:db8::1]:8443", ("2001:db8::1", 8443)), ("[::1]", ("::1", 443)), ("2001:db8::1", ("2001:db8::1", 443)),
])
def test_split_host_port(text, expected):
    assert sc.split_host_port(text, 443) == expected


def test_split_host_port_rejects_bad_port():
    with pytest.raises(ValueError):
        sc.split_host_port("example.com:https", 443)


def test_address_family_and_route_check(monkeypatch):
    assert sc.address_family("::1") == socket.AF_INET6 and sc.address_family("10.0.0.1") == socket.AF_INET
    sc.check_route("::1")                                     # loopback always has a route

    class NoRoute:
        def __init__(self, *args):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def connect(self, address):
            raise OSError(10051, "network is unreachable")

    monkeypatch.setattr(sc.socket, "socket", NoRoute)
    with pytest.raises(ValueError, match="no working IPv6 connectivity"):
        sc.check_route("2001:db8::1")


# --- probing over ::1 --------------------------------------------------------------
def test_tcp_probe_over_ipv6(ssh6, closed6):
    result = sc.probe_port("::1", ssh6, timeout=3)
    assert result.state == sc.OPEN and result.service == "ssh" and "OpenSSH 9.6" in result.version
    assert sc.probe_port("::1", closed6, timeout=4).state == sc.CLOSED


def test_http_host_header_uses_brackets_for_ipv6():
    received = []

    def capture(conn):
        received.append(conn.recv(1024))
        conn.close()

    server = v6_listener(capture)
    sc.probe_port("::1", server.getsockname()[1], timeout=2)
    server.close()
    assert b"Host: [::1]\r\n" in received[0]


def test_udp_probe_over_ipv6(closed6):
    echo = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    echo.bind(("::1", 0))

    def serve():
        try:
            data, address = echo.recvfrom(100)
            echo.sendto(data, address)
        except OSError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    assert sc.probe_udp_port("::1", echo.getsockname()[1], timeout=1).state == sc.OPEN
    echo.close()
    assert sc.probe_udp_port("::1", closed6, timeout=1).state == sc.CLOSED


def test_ipv6_discovery(ssh6):
    assert sc.host_is_up("::1", timeout=3, ports=(ssh6,))
    assert len(sc.expand_network("fd00::/120")) == 255
    assert sc.expand_network("::1/128") == ["::1"]
    with pytest.raises(ValueError, match="/64 subnets cannot be swept"):
        sc.expand_network("fd00::/64")


def test_discover_sorts_mixed_addresses(monkeypatch):
    monkeypatch.setattr(sc, "host_is_up", lambda ip, timeout=1: True)
    assert sc.discover_hosts("fd00::/126") == ["fd00::1", "fd00::2", "fd00::3"]


def test_tls_over_ipv6():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(DATA / "localhost.pem", DATA / "localhost.key")

    def handshake(conn):
        try:
            with context.wrap_socket(conn, server_side=True) as tls:
                tls.recv(10)
        except (ssl.SSLError, OSError):
            pass

    server = v6_listener(handshake)
    info = sc.tls_info("::1", server.getsockname()[1], timeout=3, server_name="localhost")
    server.close()
    assert info["subject"] == "localhost" and "self-signed certificate" in info["findings"]


# --- CLI ----------------------------------------------------------------------------
def test_cli_scan_ipv6(ssh6, closed6, capsys):
    assert cli.run(["scan", "::1", "-p", f"{ssh6},{closed6}", "-t", "4", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["ip"] == "::1" and [r["port"] for r in data["results"]] == [ssh6]
    assert cli.run(["scan", "[::1]", "-6", "-p", str(ssh6)]) == 0
    assert f"{ssh6}/tcp" in capsys.readouterr().out
    assert cli.run(["scan", "::1", "-4", "-p", str(ssh6)]) == 1          # IPv6 literal, IPv4 forced


def test_cli_scan_without_route(monkeypatch):
    def no_route(ip):
        raise ValueError(f"no route to {ip}: this machine has no working IPv6 connectivity to it")

    monkeypatch.setattr(sc, "check_route", no_route)
    assert cli.run(["scan", "2001:db8::1", "-p", "80", "--yes"]) == 1


# --- link-local (fe80::) with an interface zone ------------------------------------------
@pytest.mark.parametrize("cidr", ["fe80::/126%15", "fe80::%15/126"])
def test_expand_link_local_network_keeps_zone(cidr):
    assert sc.expand_network(cidr) == ["fe80::1%15", "fe80::2%15", "fe80::3%15"]


@pytest.mark.parametrize("cidr", ["fe80::/126%", "fe80::/126%a b", "192.168.1.0/30%15"])
def test_expand_network_rejects_bad_zones(cidr):
    with pytest.raises(ValueError):
        sc.expand_network(cidr)


def test_resolve_keeps_zone_of_link_local_literal():
    assert sc.resolve_target("fe80::1%15") == "fe80::1%15"
    assert sc.resolve_target("[fe80::1%15]", 6) == "fe80::1%15"


def test_resolve_adds_zone_for_link_local_hostname(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, family=0, kind=0: [
        (socket.AF_INET6, 1, 6, "", ("fe80::abcd", 0, 0, 15))] if family == socket.AF_INET6 else
        (_ for _ in ()).throw(socket.gaierror("none")))
    assert sc.resolve_target("printer.local") == "fe80::abcd%15"


def link_local_with_zone():
    try:
        infos = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET6)
    except socket.gaierror:              # e.g. containers and CI machines without IPv6
        return None
    for info in infos:
        address, scope = info[4][0], info[4][3]
        if address.lower().startswith("fe80") and scope:
            return f"{address.split('%')[0]}%{scope}"
    return None


def test_scan_own_link_local_address():
    address = link_local_with_zone()
    if not address:
        pytest.skip("no link-local IPv6 address on this machine")
    server = socket.socket(socket.AF_INET6)
    try:
        server.bind((address, 0))
    except OSError:
        pytest.skip("cannot bind to the link-local address")
    server.listen(1)
    port = server.getsockname()[1]
    assert sc.probe_port(address, port, timeout=3, grab_banner=False).state == sc.OPEN
    host, zone = address.split("%")
    [expanded] = sc.expand_network(f"{host}/128%{zone}")
    assert expanded == address and sc.host_is_up(expanded, timeout=3, ports=(port,))
    server.close()


def test_dns_client_fallback_asks_for_ipv4_first(monkeypatch):
    """Regression: when the OS resolver failed, only AAAA was asked, so IPv4-only sites failed."""
    def no_os_answer(*args, **kwargs):
        raise socket.gaierror("no address")

    asked = []

    def query(name, record_type="A", *args, **kwargs):
        asked.append(record_type)
        values = {"A": "31.186.11.46"} if record_type == "A" else {}
        return dnsclient.Answer("NOERROR", [dnsclient.Record(name, t, 60, v) for t, v in values.items()], "fake")

    monkeypatch.setattr(socket, "getaddrinfo", no_os_answer)
    monkeypatch.setattr(dnsclient, "query", query)
    assert sc.resolve_target("site.test") == "31.186.11.46" and asked == ["A"]
    with pytest.raises(ValueError):
        sc.resolve_target("site.test", 6)            # IPv6 requested: A records are not used
