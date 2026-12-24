"""Shared fixtures: local TLS and UDP servers (nothing leaves this machine)."""
import ipaddress
import socket
import ssl
import threading
from pathlib import Path

import pytest

DATA = Path(__file__).parent / "data"

_ALLOWED = [ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "::1/128", "fe80::/10",              # this machine
    "192.0.2.0/24", "2001:db8::/32")]                   # reserved for documentation, nobody's hosts


@pytest.fixture(autouse=True)
def no_outside_network(monkeypatch):
    """A test that forgets to replace a network call must fail, not talk to the internet."""
    def guard(name):
        original = getattr(socket.socket, name)

        def checked(self, *args):
            address = args[-1]
            if isinstance(address, tuple) and address[0] != "localhost":
                try:
                    ip = ipaddress.ip_address(address[0].split("%")[0])
                    allowed = any(ip in net for net in _ALLOWED if net.version == ip.version)
                except ValueError:
                    allowed = False
                assert allowed, f"test tried to contact {address[0]}"
            return original(self, *args)

        monkeypatch.setattr(socket.socket, name, checked)

    for method in ("connect", "connect_ex", "sendto"):
        guard(method)


@pytest.fixture
def tls_server():
    """Factory: tls_server("localhost") serves tests/data/localhost.pem on a free port."""
    servers = []

    def start(name):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(DATA / f"{name}.pem", DATA / f"{name}.key")
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(5)
        servers.append(server)

        def serve():
            while True:
                try:
                    conn, _ = server.accept()
                except OSError:
                    return
                try:
                    with context.wrap_socket(conn, server_side=True) as tls:
                        tls.recv(100)
                except (ssl.SSLError, OSError):
                    pass

        threading.Thread(target=serve, daemon=True).start()
        return server.getsockname()[1]

    yield start
    for server in servers:
        server.close()


@pytest.fixture
def udp_server():
    """Factory: udp_server(handler) where handler(datagram) -> reply bytes or None."""
    servers = []

    def start(handler):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        servers.append(server)

        def serve():
            while True:
                try:
                    data, address = server.recvfrom(2048)
                except OSError:
                    return
                reply = handler(data)
                if reply:
                    server.sendto(reply, address)

        threading.Thread(target=serve, daemon=True).start()
        return server.getsockname()[1]

    yield start
    for server in servers:
        server.close()


@pytest.fixture
def closed_udp_port():
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port
