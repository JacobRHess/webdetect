"""Render a single self-contained HTML page describing the detection pack.

Single source of truth: detections.yml. The page is a catalog of what the pack
detects, not a live test run: every attack case with the verdict it must get
(blocked, by which CRS family or custom rule), paired against the benign traffic
that must pass. No framework, no CDN, no JavaScript, no network at view time.
Every dynamic value is HTML escaped and the output is deterministic (no embedded
timestamp), so a test can assert the committed file is current.
"""

from __future__ import annotations

import html
from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
DETECTIONS = ROOT / "detections.yml"
REPORT_PATH = ROOT / "report.html"

Case = dict[str, Any]

# CRS family / custom-rule prefix -> human label shown on the verdict pill.
FAMILIES = {
    "942": "SQLi (CRS 942)",
    "941": "XSS (CRS 941)",
    "930": "LFI (CRS 930)",
    "932": "RCE (CRS 932)",
    "933": "PHP (CRS 933)",
    "934": "SSRF (CRS 934)",
    "944": "Java/JNDI (CRS 944)",
    "921": "CRLF (CRS 921)",
    "913": "Scanner (CRS 913)",
    "9001": "webdetect custom rule",
}

_CSS = """\
:root{--bg:#0d1117;--panel:#161b22;--line:#30363d;--fg:#e6edf3;
--muted:#8b949e;--block:#f85149;--pass:#3fb950;--accent:#58a6ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.wrap{max-width:1000px;margin:0 auto;padding:32px 20px}
h1{font-size:20px;margin:0 0 4px}.sub{color:var(--muted);margin:0 0 24px}
h2.grp{font-size:13px;text-transform:uppercase;letter-spacing:.06em;
color:var(--accent);margin:28px 0 10px}
.summary{display:flex;gap:24px;margin:0 0 8px;flex-wrap:wrap}
.summary div{background:var(--panel);border:1px solid var(--line);
border-radius:8px;padding:12px 18px}.summary b{font-size:22px;display:block}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;
padding:14px 18px;margin:0 0 12px}.card h3{font-size:15px;margin:0 0 2px}
.card .meta{color:var(--muted);font-size:12px;margin:0 0 10px}
.chip{display:inline-block;border:1px solid var(--line);border-radius:999px;
padding:1px 9px;margin:0 6px 0 0;font-size:11px;color:var(--accent)}
.row{display:flex;justify-content:space-between;align-items:center;gap:12px;
border-top:1px solid var(--line);padding:9px 0}.row:last-child{padding-bottom:0}
.row code{color:var(--muted);word-break:break-all}
.pill{font-size:11px;font-weight:600;padding:2px 10px;border-radius:999px;
white-space:nowrap}
.block{background:rgba(248,81,73,.15);color:var(--block)}
.pass{background:rgba(63,185,80,.15);color:var(--pass)}
footer{color:var(--muted);font-size:12px;margin-top:28px;
border-top:1px solid var(--line);padding-top:14px}"""


def load_cases() -> list[Case]:
    cases: list[Case] = yaml.safe_load(DETECTIONS.read_text(encoding="utf-8"))["cases"]
    return cases


def _family(prefix: str) -> str:
    return FAMILIES.get(prefix, f"CRS {prefix}")


def _attack_card(case: Case) -> str:
    expect = case["expect"]
    family = _family(str(expect["rule_prefix"])) if expect.get("rule_prefix") else "blocked"
    return (
        '<div class="card">'
        f"<h3>{html.escape(case['desc'])}</h3>"
        f'<p class="meta"><span class="chip">{html.escape(case["technique"])}</span>'
        f"<code>{html.escape(case['id'])}</code></p>"
        '<div class="row"><span>must be blocked</span>'
        f'<span class="pill block">{html.escape(family)}</span></div>'
        "</div>"
    )


def _benign_row(case: Case) -> str:
    return (
        '<div class="row"><span>'
        f"{html.escape(case['desc'])} <code>{html.escape(case['id'])}</code>"
        "</span>"
        '<span class="pill pass">must pass</span></div>'
    )


def render() -> str:
    cases = load_cases()
    attacks = [c for c in cases if c.get("attack")]
    benign = [c for c in cases if not c.get("attack")]

    grouped: dict[str, list[Case]] = defaultdict(list)
    for c in attacks:
        grouped[c["technique"]].append(c)
    grouped = dict(sorted(grouped.items()))

    families = {
        _family(str(c["expect"]["rule_prefix"])) for c in attacks if c["expect"].get("rule_prefix")
    }

    groups_html = []
    for tid, group in grouped.items():
        cards = "\n".join(_attack_card(c) for c in group)
        groups_html.append(f'<h2 class="grp">{html.escape(tid)}</h2>\n{cards}')
    benign_html = (
        '<h2 class="grp">Legitimate traffic</h2>'
        '<div class="card">' + "".join(_benign_row(c) for c in benign) + "</div>"
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>webdetect detection catalog</title>
<style>{_CSS}</style>
</head>
<body>
<div class="wrap">
<h1>webdetect detection catalog</h1>
<p class="sub">Every web attack the pack catches, with the verdict it must get
from ModSecurity + OWASP CRS, paired against benign traffic that must pass.
Generated from detections.yml; CI replays each case against the real engine.</p>
<div class="summary">
<div><b>{len(attacks)}</b>attack detections</div>
<div><b>{len(grouped)}</b>ATT&amp;CK techniques</div>
<div><b>{len(families)}</b>rule families</div>
<div><b>{len(benign)}</b>benign fixtures</div>
</div>
{"".join(groups_html)}
{benign_html}
<footer>Open offline; no external resources are loaded. This page is the spec,
not a test run: the verdicts here are what CI asserts on every push.</footer>
</div>
</body>
</html>
"""


def main() -> None:
    REPORT_PATH.write_text(render(), encoding="utf-8")
    print(f"wrote {REPORT_PATH.name}")


if __name__ == "__main__":
    main()
