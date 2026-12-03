"""HTTP probe for bug bounty recon: which hosts serve a website, and what is it?

For every host one GET / is sent per scheme (like a browser visit), redirects
are recorded but NOT followed (a redirect may point out of scope), and the
reply is summarised: status, title, server, redirect target and technology
hints. Requests are rate limited and carry the programme's identification
header. Nothing is attacked; this only builds the list you test by hand.
"""

import html
import http.client
import re
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field

from netshield import scanning

# Generic on purpose: identify yourself only through the programme's header (scope file or -H).
USER_AGENT = "NetShield-CLI"
_TITLE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)
_GENERATOR = re.compile(rb"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']{1,60})", re.I)
_PRODUCT_VERSION = re.compile(r"([A-Za-z][\w.\- ]*?)/(\d[\w.\-]*)")
_MAX_BODY = 65536

# (where, needle, technology). where: header name, "cookie" (cookie name), or "body".
FINGERPRINTS = [
    ("cookie", "phpsessid", "PHP"), ("cookie", "jsessionid", "Java"),
    ("cookie", "asp.net_sessionid", "ASP.NET"), ("cookie", "laravel_session", "Laravel"),
    ("cookie", "wordpress_", "WordPress"), ("cookie", "ci_session", "CodeIgniter"),
    ("x-drupal-cache", "", "Drupal"), ("x-shopify-stage", "", "Shopify"),
    ("cf-ray", "", "Cloudflare"), ("x-amz-cf-id", "", "Amazon CloudFront"),
    ("x-vercel-id", "", "Vercel"), ("x-github-request-id", "", "GitHub"),
    ("x-served-by", "cache-", "Fastly"), ("x-azure-ref", "", "Azure Front Door"),
    ("body", b"/wp-content/", "WordPress"), ("body", b"Drupal.settings", "Drupal"),
    ("body", b"__NEXT_DATA__", "Next.js"), ("body", b"/_nuxt/", "Nuxt"),
    ("body", b"ng-version=", "Angular"), ("body", b"cdn.shopify.com", "Shopify"),
    ("body", b"Joomla!", "Joomla"),
]


@dataclass
class ProbeResult:
    url: str
    host: str
    status: int = 0
    title: str = ""
    server: str = ""
    location: str = ""
    length: int = -1
    tech: list = field(default_factory=list)
    cert_valid: bool = None        # https only: None = not https
    error: str = ""

    @property
    def alive(self):
        return self.status > 0

    def to_dict(self):
        data = asdict(self)
        data["alive"] = self.alive
        return data


RateLimiter = scanning.RateLimiter


def fingerprint(headers, body):
    """Technology hints from response headers (list of pairs) and the first part of the body."""
    lowered = {}
    for name, value in headers:
        lowered.setdefault(name.lower(), []).append(value)
    cookies = " ".join(v.split("=", 1)[0].strip().lower() for v in lowered.get("set-cookie", []))
    found = []
    for header in ("server", "x-powered-by"):
        for value in lowered.get(header, []):
            match = _PRODUCT_VERSION.search(value)
            found.append(f"{match.group(1).strip()} {match.group(2)}" if match else value.strip())
    for where, needle, tech in FINGERPRINTS:
        if where == "cookie":
            hit = any(name.startswith(needle) for name in cookies.split())
        elif where == "body":
            hit = needle in body
        else:
            values = lowered.get(where, [])
            hit = bool(values) and (not needle or any(needle in v.lower() for v in values))
        if hit:
            found.append(tech)
    generator = _GENERATOR.search(body)
    if generator:
        found.append(generator.group(1).decode("utf-8", errors="replace").strip())
    unique = []
    for item in found:
        if item and item.lower() not in (u.lower() for u in unique):
            unique.append(item)
    # "WordPress" adds nothing next to "WordPress 6.4": keep the more specific entry
    return [item for item in unique
            if not any(other != item and other.lower().startswith(item.lower() + " ") for other in unique)]


def page_title(body):
    match = _TITLE.search(body)
    if not match:
        return ""
    text = html.unescape(match.group(1).decode("utf-8", errors="replace"))
    return " ".join(text.split())[:80]


def _request(scheme, host, port, path, headers, timeout, verify):
    if scheme == "https":
        context = ssl.create_default_context()
        if not verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
    else:
        connection = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        body = response.read(_MAX_BODY)
        return response.status, response.getheaders(), body
    finally:
        connection.close()


def probe_url(url, extra_headers=None, timeout=8.0, limiter=None):
    """One GET to url (no redirects followed). Never raises for network errors."""
    scheme, _, rest = url.partition("://")
    authority, _, path = rest.partition("/")
    try:
        host, port = scanning.split_host_port(authority, 443 if scheme == "https" else 80)
    except ValueError as error:
        return ProbeResult(url=url, host=authority, error=f"invalid URL: {error}")
    result = ProbeResult(url=url, host=host)
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*",
               "Host": f"[{host}]" if ":" in host else host}
    if port not in (80, 443):
        headers["Host"] += f":{port}"
    headers.update(extra_headers or {})
    if limiter:
        limiter.wait()
    try:
        try:
            status, response_headers, body = _request(scheme, host, port, "/" + path, headers, timeout, True)
            result.cert_valid = True if scheme == "https" else None
        except ssl.SSLCertVerificationError:
            # Invalid certificates are common on forgotten subdomains: still look, but say so.
            if limiter:
                limiter.wait()
            status, response_headers, body = _request(scheme, host, port, "/" + path, headers, timeout, False)
            result.cert_valid = False
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as error:
        result.error = str(error) or type(error).__name__
        return result
    result.status = status
    result.title = page_title(body)
    result.tech = fingerprint(response_headers, body)
    for name, value in response_headers:
        lower = name.lower()
        if lower == "server":
            result.server = value
        elif lower == "location":
            result.location = value
        elif lower == "content-length" and value.isdigit():
            result.length = int(value)
    if result.length < 0:
        result.length = len(body)
    return result


def targets_to_urls(targets, ports=(443, 80)):
    """'example.com', 'https://a.example.com', 'b.example.com:8080' -> URLs to try."""
    urls = []
    for raw in targets:
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            continue
        if "://" in raw:
            scheme, _, rest = raw.partition("://")
            authority, slash, path = rest.partition("/")
            urls.append(f"{scheme.lower()}://{authority}/{path}")     # an explicit path is kept
            continue
        host, port = scanning.split_host_port(raw, 0)
        shown = f"[{host}]" if ":" in host else host
        for candidate in ([port] if port else ports):
            scheme = "https" if candidate in (443, 8443, 4443) else "http"
            default = 443 if scheme == "https" else 80
            urls.append(f"{scheme}://{shown}{'' if candidate == default else f':{candidate}'}/")
    seen, unique = set(), []
    for url in urls:
        if url not in seen:
            seen.add(url)
            unique.append(url)
    return unique


def probe_many(targets, scope=None, ports=(443, 80), timeout=8.0, workers=10, rate=None,
               extra_headers=None, progress=None, resolve=None):
    """Probe targets. Out-of-scope or invalid targets are skipped (no request).

    A scope's rate is a ceiling: a higher `rate` is lowered to it.
    Returns (results, skipped) with skipped = [(target, reason)].
    """
    urls, skipped = [], []
    for target in targets:
        try:
            urls += targets_to_urls([target], ports)
        except ValueError as error:
            skipped.append((target.strip(), f"invalid target: {error}"))
    if scope is not None:
        allowed, verdicts = [], {}
        for url in urls:
            host = url.split("://", 1)[1].split("/", 1)[0]
            if host not in verdicts:          # resolve each host once
                verdicts[host] = scope.check_resolved(url, resolve)
            ok, reason = verdicts[host]
            if ok:
                allowed.append(url)
            else:
                skipped.append((url, reason))
        urls = allowed
    headers = dict(scope.headers if scope else {})
    headers.update(extra_headers or {})
    limit = scope.rate if scope else 5.0
    limiter = RateLimiter(min(rate, limit) if (rate and scope) else (rate or limit))
    results = []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, 50))) as pool:
        futures = [pool.submit(probe_url, url, headers, timeout, limiter) for url in urls]
        for done, future in enumerate(futures, start=1):
            results.append(future.result())
            if progress:
                progress(done, len(futures))
    return results, skipped


def report_lines(results, skipped=(), show_dead=False):
    lines = [("title", f"{'URL':<45} {'STATUS':<7} {'TITLE':<32} TECH")]
    for r in sorted(results, key=lambda r: (not r.alive, r.url)):
        if not r.alive and not show_dead:
            continue
        if not r.alive:
            lines.append(("plain", f"{r.url:<45} {'-':<7} {r.error[:60]}"))
            continue
        status = str(r.status) + ("*" if r.cert_valid is False else "")
        title = (r.title or (f"-> {r.location}" if r.location else ""))[:32]
        role = "ok" if 200 <= r.status < 300 else "info" if 300 <= r.status < 400 else "warn"
        lines.append((role, f"{r.url:<45} {status:<7} {title:<32} {', '.join(r.tech)[:60]}"))
    alive = sum(r.alive for r in results)
    lines.append(("plain", ""))
    lines.append(("info", f"{alive} of {len(results)} URL(s) answered"
                          + (f", {len(skipped)} skipped as out of scope" if skipped else "")))
    if any(r.cert_valid is False for r in results):
        lines.append(("plain", "* invalid TLS certificate (often a forgotten or misconfigured host)"))
    for url, reason in skipped:
        lines.append(("warn", f"  skipped {url}: {reason}"))
    return lines
