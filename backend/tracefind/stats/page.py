"""Private /stats page: server-rendered, Maypen brand, no scripts."""
from __future__ import annotations

from datetime import datetime
from html import escape

COUNTRY_NAMES = {
    "CA": "Canada", "US": "United States", "JM": "Jamaica", "TT": "Trinidad & Tobago", "BB": "Barbados",
    "BS": "Bahamas", "GY": "Guyana", "BZ": "Belize", "KY": "Cayman Islands", "LC": "Saint Lucia",
    "GD": "Grenada", "VC": "St Vincent", "AG": "Antigua & Barbuda", "DM": "Dominica", "KN": "St Kitts & Nevis",
    "HT": "Haiti", "DO": "Dominican Rep.", "PR": "Puerto Rico", "TC": "Turks & Caicos", "BM": "Bermuda",
    "SR": "Suriname", "CU": "Cuba", "GB": "United Kingdom", "IE": "Ireland", "FR": "France", "DE": "Germany",
    "NL": "Netherlands", "ES": "Spain", "IT": "Italy", "PT": "Portugal", "SE": "Sweden", "NO": "Norway",
    "FI": "Finland", "DK": "Denmark", "PL": "Poland", "RU": "Russia", "UA": "Ukraine", "IN": "India",
    "PK": "Pakistan", "BD": "Bangladesh", "CN": "China", "HK": "Hong Kong", "JP": "Japan", "KR": "South Korea",
    "SG": "Singapore", "PH": "Philippines", "VN": "Vietnam", "ID": "Indonesia", "AU": "Australia",
    "NZ": "New Zealand", "BR": "Brazil", "MX": "Mexico", "CO": "Colombia", "AR": "Argentina", "NG": "Nigeria",
    "GH": "Ghana", "KE": "Kenya", "ZA": "South Africa", "AE": "UAE", "SA": "Saudi Arabia", "TR": "Turkey",
    "IL": "Israel", "EG": "Egypt",
    "XX": "Unknown", "T1": "Tor network", "": "Not recorded",
}

CSS = """
:root{--bg:#070B10;--surface:#0B1219;--border:#1E2A36;--ink:#E6EDF3;--muted:#7D8B99;--lime:#B6FF3B;
--cyan:#2DE2E6;--warn:#FFB224;--fail:#FF5A5A;--pass:#3BD17A;
--sans:"Space Grotesk",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
--mono:"JetBrains Mono",ui-monospace,Menlo,Consolas,monospace}
*{box-sizing:border-box}html{background:var(--bg)}
body{margin:0;color:var(--ink);font:15px/1.5 var(--sans)}
.wrap{max-width:980px;margin:0 auto;padding:28px 20px 60px}
header{display:flex;align-items:center;gap:12px;border-bottom:1px solid var(--border);padding-bottom:18px}
header img{height:34px}header .name{font:700 20px var(--sans)}header .name b{color:var(--lime)}
.k{font:500 13px/1 var(--mono);color:var(--cyan);margin:30px 0 12px}
h1{font-size:30px;letter-spacing:-.5px;margin:6px 0 0}
.sub{color:var(--muted);font-size:13px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}
.tile{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:16px}
.tile b{display:block;font-size:30px;line-height:1.1}
.tile span{color:var(--muted);font-size:13px}
.tile em{font-style:normal;color:var(--muted);font:12px var(--mono)}
.tile.hi b{color:var(--lime)}
.tbl{overflow-x:auto;border:1px solid var(--border);border-radius:14px}
table{width:100%;border-collapse:collapse;background:var(--surface)}
th,td{padding:10px 12px;white-space:nowrap;text-align:right;border-bottom:1px solid var(--border);font-variant-numeric:tabular-nums}
th{font:500 12px var(--mono);color:var(--muted);background:#0E1720}
th:first-child,td:first-child{text-align:left}
tr:last-child td{border-bottom:0}
td.src{font-family:var(--mono);color:var(--cyan)}
td.cc{font-family:var(--mono)}td.cc i{font-style:normal;color:var(--muted);font-family:var(--sans);margin-left:8px}
.bar{display:inline-block;height:8px;border-radius:4px;background:var(--lime);vertical-align:middle;margin-right:8px}
.bar.c{background:var(--cyan)}
.note{color:var(--muted);font-size:13px;margin-top:28px;border-top:1px solid var(--border);padding-top:16px}
code{font-family:var(--mono);color:var(--lime)}
"""


def _pct(a: int, b: int) -> str:
    return f"{round(100 * a / b)}%" if b else "—"


def _tile(label: str, n: int, extra: str = "", hi: bool = False) -> str:
    return (f'<div class="tile{" hi" if hi else ""}"><b>{n:,}</b><span>{escape(label)}</span>'
            + (f"<br><em>{escape(extra)}</em>" if extra else "") + "</div>")


def _flag(cc: str) -> str:
    if len(cc) == 2 and cc.isalpha() and cc not in ("XX",):
        return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc.upper()) + " "
    return ""


def _bar(n: int, peak: int, cls: str = "") -> str:
    return f"<span class='bar {cls}' style='width:{max(2, round(70 * n / peak)) if n else 0}px'></span>"


def render(s: dict, version: str, local_mode: bool = False) -> str:
    d, w, m = s["day"], s["week"], s["month"]

    tiles = "".join([
        _tile("visitors · 24h", d["visit"]),
        _tile("email searches · 24h", d["email_search"], hi=True),
        _tile("visitors · 7 days", w["visit"]),
        _tile("email searches · 7 days", w["email_search"], hi=True),
        _tile("visitors · 30 days", m["visit"]),
        _tile("email searches · 30 days", m["email_search"], f"{_pct(m['email_search'], m['visit'])} of visitors", hi=True),
    ])
    funnel = "".join([
        _tile("codes emailed · 30 days", m["verify_sent"], "people who started an email search"),
        _tile("emails verified · 30 days", m["verified"], f"{_pct(m['verified'], m['verify_sent'])} of codes sent"),
        _tile("found in breaches · 30 days", m["breached"], f"{_pct(m['breached'], m['email_search'])} of email searches"),
        _tile("domain scans · 30 days", m["domain_scan"], f"{w['domain_scan']} this week"),
        _tile("password checks · 30 days", m["password_check"], f"{w['password_check']} this week"),
        _tile("reports downloaded · 30 days", m["report"], f"{w['report']} this week"),
    ])

    peak = max([v["visit"] for _, v in s["daily"]] + [1])
    peak_e = max([v["email_search"] for _, v in s["daily"]] + [1])
    daily = "".join(
        f"<tr><td>{datetime.strptime(day, '%Y-%m-%d').strftime('%a %d %b')}</td>"
        f"<td>{_bar(v['visit'], peak)}{v['visit']}</td>"
        f"<td>{_bar(v['email_search'], peak_e, 'c')}{v['email_search']}</td>"
        f"<td>{v['breached']}</td><td>{v['domain_scan']}</td><td>{v['password_check']}</td></tr>"
        for day, v in s["daily"])

    cpeak = max([v["visit"] for _, v in s["countries"]] + [1])
    countries = "".join(
        f"<tr><td class='cc'>{_flag(cc)}{escape(cc or '—')}<i>{escape(COUNTRY_NAMES.get(cc, ''))}</i></td>"
        f"<td>{_bar(v['visit'], cpeak)}{v['visit']}</td><td>{v['email_search']}</td>"
        f"<td>{v['domain_scan']}</td></tr>" for cc, v in s["countries"]
    ) or "<tr><td colspan='4'>No traffic yet.</td></tr>"

    srcs = "".join(
        f"<tr><td class='src'>{escape(src)}</td><td>{v['visit']}</td><td>{v['email_search']}</td>"
        f"<td>{_pct(v['email_search'], v['visit'])}</td></tr>" for src, v in s["sources"]
    ) or "<tr><td colspan='4'>No traffic yet.</td></tr>"

    country_note = ("Countries need Cloudflare: they're read from the <code>CF-IPCountry</code> header, so they only "
                    "appear when <code>TRACEFIND_TRUST_CLOUDFLARE=1</code>. " if local_mode else
                    "Countries come from Cloudflare's <code>CF-IPCountry</code> header (XX = unknown, T1 = Tor). ")

    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex,nofollow">
<title>TraceFind stats — Maypen</title><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<style>{CSS}</style></head><body><div class="wrap">
<header><img src="/favicon.svg" alt=""><span class="name">may<b>pen</b></span></header>
<div class="k">$ tracefind --stats</div><h1>TraceFind traffic</h1>
<div class="sub">Anonymous counts · 24h / 7 / 30 days are rolling, daily rows are UTC days · v{escape(version)}</div>
<div class="k">// visitors &amp; email searches</div><div class="tiles">{tiles}</div>
<div class="k">// the rest · 30 days</div><div class="tiles">{funnel}</div>
<div class="k">// last 14 days</div>
<div class="tbl"><table><tr><th>day</th><th>visitors</th><th>email searches</th><th>breached</th><th>domain scans</th><th>password checks</th></tr>{daily}</table></div>
<div class="k">// countries · 30 days</div>
<div class="tbl"><table><tr><th>country</th><th>visitors</th><th>email searches</th><th>domain scans</th></tr>{countries}</table></div>
<div class="k">// where visitors come from · 30 days</div>
<div class="tbl"><table><tr><th>source</th><th>visitors</th><th>email searches</th><th>search rate</th></tr>{srcs}</table></div>
<p class="note">An <b>email search</b> counts when breach results are actually shown, i.e. after the inbox is verified.
{country_note}Tag ad links so they show up as their own source, e.g.
<code>https://tracefind.maypencs.net/?utm_source=facebook</code>.
Visitors are counted once per browser tab session. No IPs, emails, domains or identities are stored for these counts.</p>
</div></body></html>"""
