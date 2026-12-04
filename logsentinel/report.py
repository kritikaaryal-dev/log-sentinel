"""Report writers: colored console summary, JSON, and a self-contained HTML report."""

from __future__ import annotations

import html
import json
import os
import sys
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

from . import __version__
from .models import SEVERITY_ORDER, Alert, Event

SEVERITIES = ["critical", "high", "medium", "low"]

# --------------------------------------------------------------------------- #
# Console
# --------------------------------------------------------------------------- #

_ANSI = {"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[33m",
         "low": "\033[36m", "bold": "\033[1m", "dim": "\033[2m", "reset": "\033[0m"}


def _color(text: str, style: str, enabled: bool) -> str:
    return f"{_ANSI[style]}{text}{_ANSI['reset']}" if enabled else text


def print_console(alerts: list[Alert], stats: dict, stream=None) -> None:
    stream = stream or sys.stdout
    use_color = stream.isatty() and os.environ.get("NO_COLOR") is None
    c = lambda t, s: _color(t, s, use_color)
    counts = Counter(a.severity for a in alerts)

    print(c(f"\nLogSentinel v{__version__}", "bold"), file=stream)
    for f in stats["files"]:
        print(c(f"  {f['path']}  [{f['format']}]  {f['events']} events", "dim"),
              file=stream)
    summary = "  ".join(c(f"{s.upper()}: {counts.get(s, 0)}", s) for s in SEVERITIES)
    print(f"\n{len(alerts)} alert(s)   {summary}\n", file=stream)

    for a in alerts:
        tag = c(f" {a.severity.upper():<8} ", a.severity)
        print(f"{tag} {a.timestamp:%Y-%m-%d %H:%M:%S}  {c(a.title, 'bold')}  "
              f"[{a.technique_id}]", file=stream)
        print(f"           {a.description}", file=stream)
    if not alerts:
        print("No suspicious activity found.", file=stream)
    print(file=stream)


# --------------------------------------------------------------------------- #
# JSON
# --------------------------------------------------------------------------- #

def write_json(alerts: list[Alert], stats: dict, path: Path) -> None:
    payload = {
        "tool": "LogSentinel",
        "version": __version__,
        "generated": datetime.now().isoformat(timespec="seconds"),
        "stats": stats,
        "alerts": [a.to_dict() for a in alerts],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #

_SEV_COLOR = {"critical": "#b42318", "high": "#d4500f", "medium": "#b7791f", "low": "#2b6cb0"}

_CSS = """
:root{--bg:#f7f8fa;--card:#fff;--ink:#1a202c;--muted:#5a6473;--line:#e3e7ee;--accent:#2b6cb0}
@media (prefers-color-scheme:dark){:root{--bg:#12151b;--card:#1b2029;--ink:#e6e9ef;
--muted:#9aa4b2;--line:#2c3340;--accent:#63a4ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:26px;margin:0}h2{font-size:18px;margin:36px 0 12px}
.sub{color:var(--muted);margin:4px 0 24px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card .n{font-size:28px;font-weight:700;font-variant-numeric:tabular-nums}
.card .l{color:var(--muted);font-size:13px}
.panel{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media (max-width:800px){.grid2{grid-template-columns:1fr}}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
td.num{text-align:right;font-variant-numeric:tabular-nums}
.sev{display:inline-block;padding:2px 8px;border-radius:999px;color:#fff;font-size:12px;
font-weight:700;text-transform:uppercase;letter-spacing:.03em}
a{color:var(--accent)}code,pre{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
details{margin-top:6px}summary{cursor:pointer;color:var(--muted);font-size:13px}
pre{white-space:pre-wrap;word-break:break-all;font-size:12px;background:var(--bg);
border:1px solid var(--line);border-radius:6px;padding:8px;margin:6px 0 0}
.bar-row{display:grid;grid-template-columns:150px 1fr 40px;gap:8px;align-items:center;
margin:6px 0;font-size:13px}
.bar-track{background:var(--bg);border-radius:4px;height:14px}
.bar{height:14px;border-radius:4px;background:var(--accent)}
.empty{color:var(--muted)}footer{margin-top:48px;color:var(--muted);font-size:13px}
"""


def _bars(items: list[tuple[str, int]], color: str | None = None) -> str:
    if not items:
        return '<p class="empty">Nothing to show.</p>'
    top = max(n for _, n in items) or 1
    rows = []
    for label, n in items:
        style = f"width:{n / top * 100:.1f}%" + (f";background:{color}" if color else "")
        rows.append(f'<div class="bar-row"><span title="{html.escape(label)}">'
                    f'{html.escape(label)}</span><div class="bar-track">'
                    f'<div class="bar" style="{style}"></div></div>'
                    f'<span class="num">{n}</span></div>')
    return "".join(rows)


def _timeline_svg(alerts: list[Alert]) -> str:
    """Alerts per hour as a simple inline SVG column chart."""
    if not alerts:
        return '<p class="empty">No alerts.</p>'
    buckets = Counter(a.timestamp.replace(minute=0, second=0, microsecond=0) for a in alerts)
    start, end = min(buckets), max(buckets)
    hours = int((end - start).total_seconds() // 3600) + 1
    if hours > 24 * 14:  # too long a range: switch to days
        buckets = Counter(a.timestamp.date() for a in alerts)
        keys = sorted(buckets)
        labels = [k.strftime("%b %d") for k in keys]
    else:
        keys = [start + timedelta(hours=i) for i in range(hours)]
        labels = [k.strftime("%b %d %H:00") for k in keys]
    values = [buckets.get(k, 0) for k in keys]
    w, h, pad_l, pad_b, pad_t = 1000, 220, 36, 40, 16
    plot_h = h - pad_b - pad_t
    peak = max(values) or 1
    bw = (w - pad_l) / len(values)
    parts = [f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" '
             f'aria-label="Alerts over time" style="font-size:12px">']
    for tick in sorted({0, peak // 2, peak}):
        frac = tick / peak
        y = pad_t + plot_h * (1 - frac)
        parts.append(f'<line x1="{pad_l}" x2="{w}" y1="{y:.1f}" y2="{y:.1f}" '
                     f'stroke="currentColor" stroke-opacity=".12"/>'
                     f'<text x="{pad_l - 6}" y="{y + 4:.1f}" text-anchor="end" '
                     f'fill="currentColor" fill-opacity=".6">{tick}</text>')
    step = max(1, len(values) // 8)
    for i, (v, label) in enumerate(zip(values, labels)):
        x = pad_l + i * bw
        bh = plot_h * v / peak
        parts.append(f'<rect x="{x + bw * 0.15:.1f}" y="{pad_t + plot_h - bh:.1f}" '
                     f'width="{bw * 0.7:.1f}" height="{bh:.1f}" rx="2" fill="#2b6cb0">'
                     f'<title>{label}: {v} alert(s)</title></rect>')
        if i % step == 0:
            parts.append(f'<text x="{x + bw / 2:.1f}" y="{h - 14}" text-anchor="middle" '
                         f'fill="currentColor" fill-opacity=".6">{label}</text>')
    parts.append("</svg>")
    return "".join(parts)


def write_html(alerts: list[Alert], events: list[Event], stats: dict, path: Path) -> None:
    esc = html.escape
    counts = Counter(a.severity for a in alerts)
    cards = [f'<div class="card"><div class="n">{stats["total_events"]:,}</div>'
             f'<div class="l">Events parsed</div></div>',
             f'<div class="card"><div class="n">{len(alerts)}</div>'
             f'<div class="l">Alerts</div></div>']
    for s in SEVERITIES:
        cards.append(f'<div class="card"><div class="n" style="color:{_SEV_COLOR[s]}">'
                     f'{counts.get(s, 0)}</div><div class="l">{s.title()}</div></div>')

    # Top attacking IPs, weighted by severity so one critical outranks noise.
    ip_alerts = Counter(a.src_ip for a in alerts if a.src_ip)
    ip_rows = []
    for ip, n in ip_alerts.most_common(10):
        mine = [a for a in alerts if a.src_ip == ip]
        worst = max(mine, key=lambda a: a.severity_rank).severity
        techs = sorted({a.technique_id for a in mine})
        ip_rows.append(f'<tr><td><code>{esc(ip)}</code></td>'
                       f'<td><span class="sev" style="background:{_SEV_COLOR[worst]}">'
                       f'{worst}</span></td><td class="num">{n}</td>'
                       f'<td>{esc(", ".join(techs))}</td></tr>')

    techniques = Counter(f"{a.technique_id} {a.technique_name.split(':')[-1].strip()}"
                         for a in alerts)

    alert_rows = []
    for i, a in enumerate(alerts, 1):
        evidence = "\n".join(esc(e.raw) for e in a.evidence[:15])
        more = (f"\n... and {len(a.evidence) - 15} more line(s)"
                if len(a.evidence) > 15 else "")
        alert_rows.append(
            f'<tr><td class="num">{i}</td>'
            f'<td><span class="sev" style="background:{_SEV_COLOR[a.severity]}">'
            f'{a.severity}</span></td>'
            f'<td style="white-space:nowrap">{a.timestamp:%Y-%m-%d<br>%H:%M:%S}</td>'
            f'<td><strong>{esc(a.title)}</strong><br>{esc(a.description)}'
            f'<details><summary>Evidence ({len(a.evidence)} line(s))</summary>'
            f'<pre>{evidence}{more}</pre></details></td>'
            f'<td><a href="{a.attack_url}" target="_blank" rel="noopener">'
            f'{esc(a.technique_id)}</a><br><span style="color:var(--muted);font-size:13px">'
            f'{esc(a.technique_name)}</span></td>'
            f'<td><code>{esc(a.src_ip or "-")}</code></td></tr>')

    files = "".join(f'<tr><td><code>{esc(f["path"])}</code></td><td>{esc(f["format"])}</td>'
                    f'<td class="num">{f["events"]:,}</td></tr>' for f in stats["files"])
    period = (f'{stats["first_event"]} to {stats["last_event"]}'
              if stats.get("first_event") else "no events")

    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>LogSentinel report</title><style>{_CSS}</style></head><body><main>
<h1>LogSentinel security report</h1>
<p class="sub">Generated {datetime.now():%Y-%m-%d %H:%M} · Log period {esc(period)}</p>
<div class="cards">{''.join(cards)}</div>

<h2>Alerts over time</h2>
<div class="panel">{_timeline_svg(alerts)}</div>

<div class="grid2">
<div><h2>Top source IPs</h2><div class="panel">
{('<table><tr><th>IP</th><th>Worst</th><th>Alerts</th><th>Techniques</th></tr>'
  + ''.join(ip_rows) + '</table>') if ip_rows else '<p class="empty">None.</p>'}
</div></div>
<div><h2>MITRE ATT&amp;CK techniques</h2><div class="panel">
{_bars(techniques.most_common(10))}</div></div>
</div>

<h2>Alerts</h2>
<div class="panel" style="overflow-x:auto">
{('<table><tr><th>#</th><th>Severity</th><th>Time</th><th>Detection</th>'
  '<th>ATT&amp;CK</th><th>Source IP</th></tr>' + ''.join(alert_rows) + '</table>')
 if alert_rows else '<p class="empty">No suspicious activity found.</p>'}
</div>

<h2>Files analyzed</h2>
<div class="panel"><table><tr><th>File</th><th>Format</th><th>Events</th></tr>{files}</table></div>

<footer>LogSentinel v{__version__} · Detections mapped to
<a href="https://attack.mitre.org/" target="_blank" rel="noopener">MITRE ATT&amp;CK</a>.
Review every alert before acting on it.</footer>
</main></body></html>"""
    path.write_text(doc, encoding="utf-8")


def meets_severity(alerts: list[Alert], minimum: str) -> bool:
    """True if any alert is at or above the given severity."""
    floor = SEVERITY_ORDER[minimum]
    return any(a.severity_rank >= floor for a in alerts)
