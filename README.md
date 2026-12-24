# 🛡️ NetShield-CLI

[![tests](https://github.com/rumetsasmaz/NetShield-CLI/actions/workflows/tests.yml/badge.svg)](https://github.com/rumetsasmaz/NetShield-CLI/actions/workflows/tests.yml)

A modular, Python-based cybersecurity command-line toolkit for learning, experimentation and basic security analysis. Standard library plus `colorama` only.

> ⚠️ **Educational project.** Use it only on systems, networks, accounts and data you own or have explicit written permission to test.
>
> 🤖 **Development note:** this repository is developed with AI assistance (Claude Code).

## ✨ Tools

| Tool | What it does |
|---|---|
| **Port & Service Scanner** | Threaded **TCP and UDP** scan over **IPv4 and IPv6** (`-4` / `-6`; checks for a route first). TCP: `open` / `closed` / `filtered`, banners (passive first, then an HTTP probe), service/version detection, automatic TLS inspection on TLS ports. UDP: real DNS, NTP and SNMP probes; `open` / `closed` (ICMP unreachable) / `open\|filtered`. Port specs: `22,80`, `1-1000`, `top`, `all`. JSON/CSV reports. |
| **TLS Certificate Check** | Protocol, cipher, subject/issuer, validity, SANs, trust verdict, SHA-256 fingerprint, and findings (expired, expiring < 30 days, self-signed, untrusted, outdated protocol). |
| **HTTP Security Headers** | Grades a site A+ to F (securityheaders.com style): HTTPS redirect, HSTS, CSP (unsafe-inline/eval, wildcards, nonces), clickjacking, nosniff, Referrer-Policy, Permissions-Policy, cookie flags, version leaks. Every finding comes with a fix hint. One normal GET request, follows up to 5 redirects. |
| **Host Discovery** | TCP ping of a network: IPv4 up to `/24`, IPv6 up to `/120` (a `/64` cannot be swept address by address). |
| **Subdomain Discovery** | Passive: subdomains from public Certificate Transparency logs (crt.sh + CertSpotter, merged; one failing source is tolerated). Optional DNS check marks live names and **dangling CNAMEs** (possible subdomain-takeover leads). Nothing is sent to the target. |
| **HTTP Probe** | Which hosts serve a website: status, page title, server, redirect target, technology (Server/X-Powered-By versions, cookies, CMS markers). One GET per URL, redirects recorded but never followed, rate limited, invalid certificates flagged. |
| **Scope file** | A bug bounty programme's scope in a text file (`in:`/`out:` rules with `*.` wildcards, IP ranges, required header, request rate). Every CLI command that contacts a target accepts `--scope` and refuses anything out of scope; when the file has IP rules, names are resolved and every address is checked, so an excluded IP cannot be reached through a hostname. The header is sent by `probe`, `headers`, `report` and `disclosure`; the rate is a ceiling for `probe` and `scan`. In the menu, only HTTP Probe asks for a scope file. |
| **Packet Sniffer** | Wireshark-style live capture and decoding of IPv4 TCP/UDP/ICMP (DNS queries/answers included). tcpdump-like filters (`tcp and (port 80 or port 443) and not host 10.0.0.1`), duplicate-packet removal, `.pcap` export. Needs Administrator/root. |
| **DNS Lookup** | A, AAAA, CNAME, MX, NS, TXT, SOA, CAA via the system resolver (or `--server`), UDP with TCP fallback; warns if your resolver invents answers for non-existent names (NXDOMAIN hijacking). |
| **Email Security** | Spoofing protection grade: SPF (qualifier, 10-lookup limit, duplicates), DMARC (policy, pct, sp), DKIM at common selectors (incl. revoked keys), null MX, CAA. |
| **WHOIS / RDAP** | Registrar, creation/expiry dates, name servers, transfer lock, DNSSEC and registrar abuse contact. RDAP (JSON, via IANA bootstrap) first; classic WHOIS on port 43 for TLDs without RDAP (e.g. `.tr` via TRABIS). Subdomains are walked up to the registered name. |
| **Disclosure Contact** | Finds and validates `security.txt` (RFC 9116): where and how an organisation wants vulnerabilities reported. Without one, explains the responsible-disclosure route. |
| **Assessment Report** | Runs the passive checks (security.txt, headers, TLS, email, RDAP) and writes a Markdown/JSON report: where to report, severity summary, and per finding the evidence, impact, how to verify and the fix. No port scanning, so it only does what a normal visitor does. |
| **File Integrity Monitor** | Records a SHA-256 for every file in a folder (e.g. your website after a deployment) and later lists what was added, removed or modified, even if size and date were kept. Files that cannot be read are never counted as unchanged. A fingerprint protects the baseline itself. |
| **Server Log Summary** | Web access logs (Apache, nginx, LiteSpeed) and OpenSSH logs, `.gz` too: busiest addresses with peak rate, error rates, 404s, pages with server errors, failed logins, and logins that followed many failures. Runs entirely on your machine. |
| **Breached Password Check** | Looks a password up in known breaches (Have I Been Pwned). Only the first 5 characters of its SHA-1 are sent, never the password. |
| **Capture Analyzer** | Reads `.pcap` and **`.pcapng`** files (Wireshark's default; Ethernet/VLAN, raw IP, Linux SLL/SLL2, loopback) with no special privileges: filter, statistics, **IPv4 and IPv6**, TCP stream list and **Follow TCP Stream** (reordering, retransmission removal, gap detection). |
| **Port Database** | Look up a port number or service name, with risk notes. |
| **Password Checker / Generator** | Strength scoring with hints; `secrets`-based generator. |
| **Hash Text / Hash Cracker** | MD5, SHA-1, SHA-256, SHA-512; dictionary attack with automatic algorithm detection. |
| **Themes** | `default`, `matrix`, `hacker`, `ocean`, `mono` (saved in `~/.netshield/config.json`). |

## 📦 Install & run

Needs Python 3.10 or newer. Every pull request is tested on Windows and Linux.

```bash
git clone https://github.com/rumetsasmaz/NetShield-CLI.git
cd NetShield-CLI
pip install -r requirements.txt
python main.py
```

## 💻 Command line

`python main.py` opens the interactive menu; with arguments it behaves like a normal CLI:

```bash
python main.py scan 127.0.0.1 -p 1-1000 --format json -o report.json
python main.py scan scanme.example -p top --yes        # --yes = I am authorised to scan this target
python main.py scan 127.0.0.1 --udp                   # DNS/NTP/SNMP probes, UDP top ports
python main.py tls example.com                          # or host:port
python main.py headers example.com                      # security header grade + fixes
python main.py dns example.com -t mx,txt
python main.py mail example.com                         # SPF / DMARC / DKIM grade
python main.py whois metu.edu.tr                        # RDAP, or WHOIS where there is no RDAP
python main.py subdomains example.com --resolve --live  # CT logs + DNS, only names that exist
python main.py subdomains example.com --format txt     # one name per line, for other tools
python main.py scope init program.scope                # template scope file
python main.py scope check program.scope app.example.com
python main.py probe -l hosts.txt --scope program.scope   # live web hosts, title, technology
python main.py scan ::1 -p 22,80                       # IPv6 (or: scan example.com -6)
python main.py disclosure github.com                    # where to report vulnerabilities
python main.py report example.com -o example.com-report.md   # passive assessment, Markdown
python main.py report example.com -o example.com-report.html # same report as a printable web page
python main.py report example.com --checks disclosure,headers,tls,mail,whois,subdomains
python main.py --color never scan 127.0.0.1             # colour: auto (default) | always | never
python main.py headers https://my.site --fail-under 70  # exit 1 below 70 (for CI)
python main.py discover 192.168.1.0/24
python main.py sniff -f "tcp and port 80" -c 50 -w capture.pcap   # needs Administrator/root
python main.py analyze capture.pcap -f dns                         # no privileges needed
python main.py analyze capture.pcap --stats
python main.py analyze capture.pcap --streams           # list TCP streams
python main.py analyze capture.pcap --follow 0          # reassembled data of stream 0
python main.py analyze capture.pcap -f "ip6 and icmp6"
python main.py analyze cap.pcapng --streams --dedupe    # pktmon / pcapng, duplicate copies removed
python main.py ports ssh | hash "text" | passwd --generate 20
```

Defensive tools for your own files and servers:

```bash
python main.py integrity init ./site -b site-baseline.json    # record the current state
python main.py integrity check ./site -b site-baseline.json   # what changed? exit code 1 if anything did
python main.py logs access.log access.log.1.gz auth.log
python main.py passwd --breached                              # asks for the password, hidden
```

Diagnostics: `python main.py --verbose <command>` (on standard error) or `--log-file netshield.log`. Only command names are logged, never argument values.

Exit codes: `0` success, `1` error or refused, `2` bad usage.

## 🧪 Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -n auto      # in parallel; plain `python -m pytest` works too
```

Tests use hand-built packets and local listeners only. A guard in `tests/conftest.py` fails any test that tries to reach another host.

## 🧱 Architecture

```
main.py                  no args -> menu, args -> CLI
netshield/
  cli.py / menu.py       argparse commands / interactive menu
  base.py                BaseModule (name, description, run)
  theme.py / config.py   colours, safe output, settings
  scanning.py            scan core (returns data, never prints)
  sniffing.py            parsers, DNS, filters, stats, pcap I/O, raw-socket capture
  modules/               one BaseModule subclass per tool
tests/                   pytest suite
```

Adding a tool = write a `BaseModule` subclass in `netshield/modules/` and list it in `netshield/modules/__init__.py`.

## 📝 Notes & limits

* On Windows a refused connection is reported after ~2 s, so the default timeout is 2.5 s there. Below ~2 s, `closed` and `filtered` cannot be told apart.
* The scanner uses plain TCP connects and ordinary UDP datagrams (no raw SYN scan, no OS fingerprinting).
* UDP: silence is reported as `open|filtered`, never as open. Unknown UDP ports get a single zero byte as probe, so only services that answer it are detected.
* TLS certificate details come from Python's private `ssl._ssl._test_decode_cert`; if a future Python removes it, protocol/cipher/fingerprint/trust are still reported.
* IPv6 is decoded from pcap files and on Linux live capture. **Live IPv6 capture on Windows is not supported.** On Windows the sniffer sees IPv4 only, on one interface, and needs an elevated terminal.
* Scope rules are per host: a rule that limits a path (`https://acme.com/app/*`) is rejected rather than silently widened to the whole host. A name is resolved again when it is contacted; DNS that changes between the check and the request (round-robin) is not re-checked.
* The scope file is only as good as what you copy into it: re-read the programme page, which may forbid things a scope file cannot express (e.g. no automated tools, test accounts only). `headers` and `report` follow redirects after the scope check of the first host; `probe` never follows redirects.
* The integrity monitor compares two moments, it does not watch continuously, and it cannot tell a good change from a bad one. Keep the baseline where whoever can change the files cannot change it, or note its fingerprint and pass `--fingerprint`.
* The log summary counts failed web logins only when the server answers a login POST with 401, 403 or 429; many applications answer 200 and stay invisible here.
* Subdomain discovery sends the searched domain to crt.sh and SSLMate CertSpotter. CT logs only show names that ever had a public certificate; internal names and names under a wildcard certificate stay hidden. crt.sh is often slow (30-60 s). "Dangling CNAME" is a lead, not proof: verify by hand and never claim the resource yourself.
* IPv6 scanning was tested on the loopback (`::1`) and on the machine's own link-local address, not against a global IPv6 host (the development machine has no IPv6 internet connectivity). Link-local targets need their interface: `scan fe80::1%15`, `discover fe80::/120%15` (the number after `%` is the interface index).
* DMARC is inherited from parent domains (walking up to two labels, without a public-suffix list). WHOIS text formats differ per registry, so the WHOIS fallback is best-effort; RDAP results are structured.
* The tools give leads, not report-ready findings: some resolvers (including the one this was developed on) tamper with answers. Re-check with `--server 1.1.1.1` and by hand before contacting anyone.
* SPF lookup counting is top-level only (nested `include:` records are not followed). DKIM can only be found at well-known selector names, so "not found" never proves it is missing.
* pcapng support was tested with files built from the specification and with a real Windows `pktmon` capture (`pktmon etl2pcap`), not yet with a file written by Wireshark itself. pktmon logs every packet at several components (14 copies in our test): use `analyze --dedupe`, or capture with `pktmon start --capture --comp nics`. On Wi-Fi, pktmon stores raw 802.11 frames while labelling the file as Ethernet; NetShield detects and decodes these (Wireshark would show them as malformed Ethernet).
* The header audit checks one page's response headers. It cannot know intent: a cookie that is deliberately readable by JavaScript (e.g. analytics) is still flagged for missing `HttpOnly`.
* Follow Stream shows captured data only (no TLS decryption); loss at the end of a stream cannot be detected.
* On Linux the sniffer listens on all interfaces (`-i` only applies to Windows). Live capture there was tested in a container on loopback traffic.
* `tests/data/*.key` are throwaway private keys for local TLS test servers; they protect nothing.
* Service detection concepts (port states, passive banner wait before probing) follow nmap's public documentation; the code and signatures are original.

## 🗺️ Roadmap

- [x] Modular architecture, themes, threaded scanner, packet sniffer
- [x] `argparse` commands, pcap export/import, DNS decoding, capture filters, statistics, tests
- [x] UDP scan (DNS, NTP, SNMP), TLS certificate inspection, IPv6 decoding, Follow TCP Stream
- [ ] More service probes and signatures (UDP: SSDP, mDNS, NetBIOS)
- [x] HTTP security header audit
- [x] DNS lookup, email security (SPF/DMARC/DKIM), WHOIS/RDAP, security.txt finder, `.pcapng` reading, coloured CLI output
- [x] Passive subdomain discovery (CT logs), IPv6 scanning and discovery
- [x] Bug bounty recon: scope files enforced by every target command, HTTP probe with technology fingerprinting
- [x] File integrity monitor, server log summary, breached password check, HTML report, diagnostics log
- [ ] Live IPv6 capture on Windows (needs Npcap), HTTP request/response view
- [ ] Recursive SPF lookup counting, public-suffix list for DMARC organisational domains

## 🎯 Bug bounty workflow

```bash
# Work inside recon/ : *.scope files and recon/ are git-ignored, so programme data stays private
mkdir recon

# 1. Copy the programme's scope into a file (in/out rules, required header, rate)
python main.py scope init recon/acme.scope

# 2. Recon: passive subdomains -> which ones serve a website (out-of-scope names never contacted)
python main.py subdomains acme.com --scope recon/acme.scope --format txt -o recon/hosts.txt
python main.py probe -l recon/hosts.txt --scope recon/acme.scope --format txt -o recon/live.txt

# 3. Test the interesting hosts BY HAND (Burp Suite), within the programme rules
# 4. Passive checks + write-up
python main.py report app.acme.com --scope recon/acme.scope -o recon/app.acme.com-report.md
```

NetShield does the recon and bookkeeping. It does **not** send attack payloads (no fuzzing, no injection tests, no brute force): finding and confirming a vulnerability is manual work in a tool such as Burp Suite, inside the programme's rules.

## 🐞 Reporting vulnerabilities to organisations

1. Run `python main.py disclosure <domain>` to find the official channel (security.txt), or look for the company's bug bounty / disclosure programme (HackerOne, Bugcrowd, Intigriti, YesWeHack). `python main.py report <domain>` puts the channel and all passive findings into one Markdown document (files named `*-report.md` are git-ignored so reports about other organisations are never published by accident).
2. Test **only** what the programme lists as in scope. Unauthorised testing can be a crime (in Turkey: TCK 243-244), even with good intentions.
3. Passive findings (headers, TLS, SPF/DMARC) are a start, but many programmes classify them as informational. Describe impact, steps to reproduce and a fix, and never access, change or keep data that is not yours.

## 🔒 Ethical use

For personal labs, CTFs, local testing and systems you are authorised to assess. Never use it for unauthorised access. The author is not responsible for misuse.

## 👨‍💻 Author

**Rumet Şaşmaz**: https://github.com/rumetsasmaz
