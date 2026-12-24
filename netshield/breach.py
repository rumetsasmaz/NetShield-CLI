"""Has this password appeared in a known data breach? (Have I Been Pwned)

The password never leaves this machine. Only the first 5 of the 40 hex digits
of its SHA-1 are sent; the service answers with every suffix it knows for that
prefix (hundreds) and the comparison happens here. "Add-Padding" also hides
the size of the reply from anyone watching the connection.
"""

import hashlib
import ssl
import urllib.error
import urllib.request

RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"


class BreachError(ValueError):
    pass


def split_hash(password):
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def count_in_response(suffix, body):
    for line in body.splitlines():
        found, _, count = line.strip().partition(":")
        if found.upper() == suffix:
            return int(count) if count.strip().isdigit() else 0     # padding entries have count 0
    return 0


def _fetch(prefix, timeout):
    request = urllib.request.Request(RANGE_URL.format(prefix=prefix),
                                     headers={"User-Agent": "NetShield-CLI", "Add-Padding": "true"})
    with urllib.request.urlopen(request, timeout=timeout, context=ssl.create_default_context()) as response:
        return response.read(5_000_000).decode("ascii", errors="replace")


def breach_count(password, timeout=10.0, fetch=_fetch):
    """How often the password occurs in known breaches (0 = not found).

    Raises BreachError if the service cannot be reached: "unknown" must never
    look like "safe".
    """
    if not password:
        raise BreachError("the password is empty")
    prefix, suffix = split_hash(password)
    try:
        body = fetch(prefix, timeout)
    except (urllib.error.URLError, OSError) as error:
        raise BreachError(f"could not reach the breach service: {getattr(error, 'reason', error)}") from None
    if ":" not in body:
        raise BreachError("unexpected answer from the breach service")
    return count_in_response(suffix, body)


def verdict(count):
    """(role, text) for the user."""
    if count:
        return "error", (f"[!] Found {count:,} times in known breaches. Do not use this password anywhere; "
                         "change it where you already do.")
    return "ok", "[+] Not found in known breaches. (That does not make a weak password strong.)"
