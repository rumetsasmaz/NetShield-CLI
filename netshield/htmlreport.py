"""Render an assessment as one self-contained HTML page (open, print or send as PDF).

Everything taken from the target is escaped: a report about a hostile site
must not be able to run anything in the reader's browser. The page has no
scripts, loads nothing from the network and says so in its own CSP.
"""

from html import escape

from netshield.report import SEVERITIES

_STYLE = """
:root{--bg:#f6f7f9;--card:#fff;--text:#1c2330;--muted:#5b6475;--line:#dde1e8;
--High:#b42318;--Medium:#b54708;--Low:#175cd3;--Informational:#5b6475}
@media (prefers-color-scheme:dark){:root{--bg:#12151b;--card:#1b2029;--text:#e8ebf1;--muted:#a0a9ba;--line:#2f3644;
--High:#ff8a7a;--Medium:#ffb26b;--Low:#8db8ff;--Informational:#a0a9ba}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.55 system-ui,"Segoe UI",sans-serif}
main{max-width:860px;margin:0 auto;padding:32px 16px}
h1{font-size:1.7rem;margin:0 0 4px;overflow-wrap:anywhere}h2{font-size:1.2rem;margin:32px 0 12px}
h3{font-size:1.05rem;margin:0 0 8px;overflow-wrap:anywhere}
.muted{color:var(--muted)}
.counts{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin:20px 0}
.count,article{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px}
.count b{display:block;font-size:1.6rem}article{margin:0 0 12px;break-inside:avoid}
.High{color:var(--High)}.Medium{color:var(--Medium)}.Low{color:var(--Low)}.Informational{color:var(--Informational)}
dl{margin:0;display:grid;grid-template-columns:130px 1fr;gap:6px 12px}dt{color:var(--muted)}
dd{margin:0;min-width:0;overflow-wrap:anywhere}code{font:0.9em ui-monospace,Consolas,monospace}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}
td,th{text-align:left;padding:8px 12px 8px 0;border-bottom:1px solid var(--line)}
@media (max-width:560px){dl{grid-template-columns:1fr;gap:2px}dd{margin-bottom:8px}}
@media print{:root{--bg:#fff;--card:#fff;--text:#000;--muted:#444;--line:#bbb}main{max-width:none;padding:0}}
"""


def _table(headers, rows):
    head = "".join(f"<th>{escape(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{escape(str(c))}</td>" for c in row) + "</tr>" for row in rows)
    return f'<div class="scroll"><table><tr>{head}</tr>{body}</table></div>'


def _finding(number, item):
    rows = [("Check", escape(item.check)), ("Evidence", f"<code>{escape(item.evidence)}</code>")]
    if item.impact:
        rows.append(("Impact", escape(item.impact)))
    if item.reproduce:
        rows.append(("How to verify", f"<code>{escape(item.reproduce)}</code>"))
    if item.fix:
        rows.append(("Recommended fix", escape(item.fix)))
    details = "".join(f"<dt>{label}</dt><dd>{value}</dd>" for label, value in rows)
    return (f'<article><h3>{number}. <span class="{item.severity}">{escape(item.severity)}</span>: '
            f"{escape(item.title)}</h3><dl>{details}</dl></article>")


def to_html(result):
    counts = result.counts()
    parts = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
        f"<title>Security assessment: {escape(result.target)}</title><style>{_STYLE}</style></head><body><main>",
        f"<h1>Security assessment: {escape(result.target)}</h1>",
        f'<p class="muted">{escape(result.started)} (UTC), NetShield-CLI, passive checks only</p>',
        '<div class="counts">',
        *[f'<div class="count"><b class="{s}">{counts[s]}</b>{s}</div>' for s in SEVERITIES],
        "</div>",
        "<p>Based on public information: one HTTP request, one TLS handshake, public DNS records, registration "
        "data and security.txt. Severities are approximate guidance, not CVSS scores. Verify every finding by "
        "hand before acting on it.</p>",
    ]
    if result.grades:
        parts += ["<h2>Results by check</h2>", _table(["Check", "Result"], result.grades.items())]
    parts.append("<h2>Findings</h2>")
    parts += [_finding(n, item) for n, item in enumerate(result.items, 1)] or \
        ["<p>No issues found by the passive checks.</p>"]
    parts += ["<h2>Where to report</h2><ul>",
              *[f"<li>{escape(line)}</li>" for line in result.contact or ["(not checked)"]], "</ul>"]
    if result.subdomains:
        parts += ["<h2>Subdomains in Certificate Transparency logs</h2>",
                  _table(["Name", "DNS"], [(name, status or "-") for name, status in result.subdomains])]
    notes = [f"{check} check could not run: {message}" for check, message in result.errors.items()] + result.notes
    if notes:
        parts += ["<h2>Notes</h2><ul>", *[f"<li>{escape(note)}</li>" for note in notes], "</ul>"]
    parts.append("</main></body></html>")
    return "\n".join(parts)
