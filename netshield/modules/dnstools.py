from netshield import disclosure, dnsclient, mailsec, subdomains, whois
from netshield.base import BaseModule
from netshield.theme import STATUS_ROLES, ask, say

DEFAULT_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA")


def lookup_lines(domain, types=DEFAULT_TYPES, server=None):
    """Run lookups and return [(role, text)]. Raises dnsclient.DnsError."""
    lines, resolver = [], ""
    for record_type in types:
        answer = dnsclient.query(domain, record_type, server)
        resolver = answer.server
        if answer.rcode == "NXDOMAIN":
            return [("error", f"{domain} does not exist (NXDOMAIN, resolver {resolver})")]
        for record in answer.records:
            if record.type == record_type:
                value = record.value
                if record_type == "MX" and mailsec.is_null_mx([value]):
                    value = "0 .   (null MX: this domain accepts no mail)"
                lines.append(("ok", f"{record.type:<6} {value}   (ttl {record.ttl})"))
    header = [("title", f"DNS records for {domain}   (resolver {resolver})")]
    if not lines:
        lines = [("warn", "no records of the requested types")]
    if mailsec.resolver_rewrites_nxdomain(server, record_type="A"):
        lines.append(("warn", f"note: resolver {resolver} invents A records for names that do not exist "
                              "(NXDOMAIN hijacking). Use --server 1.1.1.1 to check a name's existence."))
    return header + lines


class DnsLookupModule(BaseModule):
    name = "DNS Lookup"
    description = "A, AAAA, CNAME, MX, NS, TXT and CAA records of a domain"

    def run(self):
        domain = ask("Domain (e.g. example.com):")
        try:
            for role, text in lookup_lines(domain):
                say(role, text)
        except dnsclient.DnsError as error:
            say("error", f"[-] {error}")


class MailSecurityModule(BaseModule):
    name = "Email Security (SPF/DMARC/DKIM)"
    description = "How well a domain is protected against email spoofing"

    def run(self):
        domain = ask("Domain (e.g. example.com):")
        try:
            report = mailsec.audit_domain(domain)
        except dnsclient.DnsError as error:
            say("error", f"[-] {error}")
            return
        for status, text in mailsec.report_lines(report):
            say(STATUS_ROLES[status], text)


class WhoisModule(BaseModule):
    name = "WHOIS / RDAP"
    description = "Registrar, dates, name servers, transfer lock and DNSSEC of a domain"

    def run(self):
        domain = ask("Domain (e.g. example.com):")
        try:
            info = whois.lookup(domain)
        except whois.WhoisError as error:
            say("error", f"[-] {error}")
            return
        for status, text in whois.report_lines(info):
            say(STATUS_ROLES[status], text)


class DisclosureModule(BaseModule):
    name = "Find Disclosure Contact (security.txt)"
    description = "Where and how an organisation wants vulnerabilities reported (RFC 9116)"

    def run(self):
        domain = ask("Domain (e.g. example.com):")
        try:
            result = disclosure.find_security_txt(domain)
        except disclosure.DisclosureError as error:
            say("error", f"[-] {error}")
            return
        for status, text in disclosure.report_lines(domain, result):
            say(STATUS_ROLES[status], text)


class SubdomainModule(BaseModule):
    name = "Subdomain Discovery (CT logs)"
    description = "Passive: subdomains from public Certificate Transparency logs, optional DNS check"

    def run(self):
        domain = ask("Domain (e.g. example.com):")
        check_dns = ask("Look the names up in DNS too? [Y/n]:").lower() not in ("n", "no")
        say("dim", "Asking crt.sh and CertSpotter; crt.sh can take up to a minute...")
        try:
            result = subdomains.discover(domain, resolve_names=check_dns)
        except subdomains.DiscoveryError as error:
            say("error", f"[-] {error}")
            return
        for role, text in subdomains.report_lines(result):
            say(role, text)


class ProbeModule(BaseModule):
    name = "HTTP Probe (recon)"
    description = "Which hosts serve a website: status, title, technology. Use with a scope file"

    def run(self):
        from netshield import probe, scope as scope_module
        scope_path = ask("Scope file (Enter for none):")
        program = None
        if scope_path:
            try:
                program = scope_module.load_scope(scope_path)
            except scope_module.ScopeError as error:
                say("error", f"[-] {error}")
                return
        raw = ask("Hosts or URLs, comma separated (or @file.txt):")
        if raw.startswith("@"):
            try:
                with open(raw[1:], encoding="utf-8") as file:
                    targets = file.read().splitlines()
            except OSError as error:
                say("error", f"[-] {error}")
                return
        else:
            targets = [t.strip() for t in raw.split(",") if t.strip()]
        if not targets:
            say("error", "[-] No targets.")
            return
        if program is None and ask("No scope file: are all targets authorised? [y/N]:").lower() not in ("y", "yes"):
            say("error", "[-] Cancelled.")
            return
        results, skipped = probe.probe_many(targets, scope=program)
        for role, text in probe.report_lines(results, skipped):
            say(role, text)
