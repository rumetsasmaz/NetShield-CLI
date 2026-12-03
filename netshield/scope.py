"""Bug bounty programme scope: which targets may be tested, and how.

A scope file is plain text, one rule per line:

    # Example programme (copy the rules from the programme page)
    in:  *.example.com          # any subdomain (not example.com itself)
    in:  example.com            # exactly this name
    in:  203.0.113.0/24         # an IP range
    out: admin.example.com      # out of scope wins over in scope
    out: *.corp.example.com
    header: X-Bug-Bounty: yourhandle     # extra header many programmes require
    rate: 5                     # max requests per second

Every NetShield command that contacts a target refuses anything not in scope
when a scope file is given. URLs (https://app.example.com/*) are reduced to
their host, so rules can be pasted from programme pages.
"""

import ipaddress
import socket
from dataclasses import dataclass, field


class ScopeError(ValueError):
    pass


def resolve_all(host):
    """Every IPv4/IPv6 address a name resolves to (empty list if it does not resolve)."""
    try:
        infos = socket.getaddrinfo(host, None, 0, socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    return sorted({info[4][0].split("%")[0] for info in infos})


def _is_ip(text):
    try:
        ipaddress.ip_address(text.split("%")[0])
        return True
    except ValueError:
        return False


def _host_of(text):
    text = text.strip().lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]
    if text.startswith("["):                      # [IPv6]:port
        return text[1:].split("]", 1)[0]
    if text.count(":") == 1:                      # host:port
        text = text.split(":", 1)[0]
    return text.rstrip(".")


@dataclass
class Rule:
    pattern: str
    line: int = 0

    def matches(self, host):
        pattern = self.pattern
        try:
            network = ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            network = None
        if network is not None:
            try:
                return ipaddress.ip_address(host.split("%")[0]) in network
            except ValueError:
                return False
        if pattern.startswith("*."):
            return host.endswith(pattern[1:])     # '.example.com': subdomains only
        return host == pattern


@dataclass
class Scope:
    include: list = field(default_factory=list)
    exclude: list = field(default_factory=list)
    headers: dict = field(default_factory=dict)
    rate: float = 5.0
    source: str = ""

    def check(self, target, ip=None):
        """Return (allowed, reason). Out-of-scope rules win; the IP is checked too if given."""
        host = _host_of(target)
        candidates = [host] + ([ip] if ip and ip != host else [])
        for rule in self.exclude:
            for candidate in candidates:
                if rule.matches(candidate):
                    return False, f"{candidate} is OUT of scope (rule 'out: {rule.pattern}', line {rule.line})"
        for rule in self.include:
            for candidate in candidates:
                if rule.matches(candidate):
                    return True, f"{candidate} is in scope (rule 'in: {rule.pattern}')"
        return False, f"{host} matches no 'in:' rule in {self.source or 'the scope file'}"

    def allows(self, target, ip=None):
        return self.check(target, ip)[0]

    @property
    def has_ip_rules(self):
        return any(_is_ip(r.pattern.split("/")[0]) for r in self.include + self.exclude)

    def check_resolved(self, target, resolve=None):
        """Like check(), but when IP rules exist a name is resolved and EVERY address is
        checked, so 'out: 203.0.113.66' cannot be bypassed through a hostname."""
        host = _host_of(target)
        if _is_ip(host) or not self.has_ip_rules:
            return self.check(target)
        addresses = (resolve or resolve_all)(host)
        if not addresses:
            return False, f"{host} does not resolve, so the scope's IP rules cannot be checked"
        by_name = self.check(host)
        for address in addresses:
            allowed, reason = self.check(host, ip=address)      # an excluded address always refuses
            if not allowed:
                return False, reason
            if not by_name[0] and not self.allows(address):    # not in scope by name: every IP must be
                return False, f"{host} resolves to {address}, which matches no 'in:' rule"
        return True, by_name[1] if by_name[0] else f"{host} resolves only to in-scope addresses"

    def require_resolved(self, target, resolve=None):
        allowed, reason = self.check_resolved(target, resolve)
        if not allowed:
            raise ScopeError(f"refusing to contact {_host_of(target)}: {reason}")

    def require(self, target, ip=None):
        """Raise ScopeError unless target is in scope."""
        allowed, reason = self.check(target, ip)
        if not allowed:
            raise ScopeError(f"refusing to contact {_host_of(target)}: {reason}")


def _looks_like_prefix(text):
    """'203.0.113.0/24' or '2001:db8::/48': a network prefix, not a path."""
    try:
        ipaddress.ip_network(text, strict=False)
        return True
    except ValueError:
        return False


def parse_scope(text, source=""):
    scope = Scope(source=source)
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        key, sep, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if not sep or not value:
            raise ScopeError(f"{source or 'scope'} line {number}: expected 'in:', 'out:', 'header:' or 'rate:'")
        if key in ("in", "out"):
            after_scheme = value.split("://", 1)[-1]
            path = after_scheme.split("/", 1)[1] if "/" in after_scheme else ""
            if path not in ("", "*") and not _looks_like_prefix(after_scheme):
                raise ScopeError(f"line {number}: '{value}' limits a path; NetShield checks hosts only. "
                                 "Use 'in: <host>' and respect the path limit by hand")
            try:                          # an IP range first: '/24' is a prefix, not a URL path
                network = ipaddress.ip_network(value, strict=False)
                pattern = str(network.network_address) if network.num_addresses == 1 else str(network)
            except ValueError:
                pattern = _host_of(value)
            if not pattern or pattern in ("*", "*.") or pattern.startswith("*.*"):
                raise ScopeError(f"line {number}: '{value}' is too broad to be a scope rule")
            if "*" in pattern[1:] or (pattern.startswith("*") and not pattern.startswith("*.")):
                raise ScopeError(f"line {number}: only a leading '*.' wildcard is supported ('{value}')")
            (scope.include if key == "in" else scope.exclude).append(Rule(pattern, number))
        elif key == "header":
            name, sep2, header_value = value.partition(":")
            if not sep2 or not name.strip():
                raise ScopeError(f"line {number}: header must look like 'header: Name: value'")
            scope.headers[name.strip()] = header_value.strip()
        elif key == "rate":
            try:
                scope.rate = float(value)
            except ValueError:
                raise ScopeError(f"line {number}: rate must be a number of requests per second") from None
            if not 0 < scope.rate <= 100:
                raise ScopeError(f"line {number}: rate must be between 0 and 100 requests per second")
        else:
            raise ScopeError(f"line {number}: unknown key '{key}'")
    if not scope.include:
        raise ScopeError(f"{source or 'scope'}: no 'in:' rules, so nothing would be in scope")
    return scope


def load_scope(path):
    try:
        with open(path, encoding="utf-8") as file:
            return parse_scope(file.read(), source=str(path))
    except FileNotFoundError:
        raise ScopeError(f"scope file not found: {path}") from None


TEMPLATE = """# NetShield scope file. Copy the rules from the programme's scope page.
# Anything not matched by an 'in:' rule is refused. 'out:' rules always win.
in:  *.example.com
in:  example.com
out: admin.example.com
header: X-Bug-Bounty: your-handle
rate: 5
"""
