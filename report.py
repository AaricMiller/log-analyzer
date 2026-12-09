"""Render a Report as terminal text, JSON or a self-contained HTML page."""

from __future__ import annotations

import html
import json
import textwrap
from collections import Counter
from dataclasses import asdict
from datetime import datetime

from .analyzer import Report
from .models import SEVERITIES, Alert

COLORS = {"critical": "\033[1;97;41m", "high": "\033[1;91m", "medium": "\033[93m",
          "low": "\033[96m", "dim": "\033[2m", "bold": "\033[1m"}
RESET = "\033[0m"

EVENT_LABELS = {"failed_login": "failed SSH logins", "invalid_user": "invalid-user attempts",
                "accepted_login": "successful SSH logins", "http": "web requests"}


def _fmt_time(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S") if dt else "-"


def _span(alert: Alert) -> str:
    if alert.first_seen.date() == alert.last_seen.date():
        return f"{_fmt_time(alert.first_seen)} → {alert.last_seen:%H:%M:%S}"
    return f"{_fmt_time(alert.first_seen)} → {_fmt_time(alert.last_seen)}"


def _plural(n: int, word: str) -> str:
    return f"{n:,} {word}{'' if n == 1 else 's'}"


def severity_counts(alerts: list[Alert]) -> dict[str, int]:
    counts = Counter(a.severity for a in alerts)
    return {s: counts.get(s, 0) for s in SEVERITIES}


# --- Text -------------------------------------------------------------------------

def render_text(report: Report, color: bool = True, max_evidence: int = 3) -> str:
    def c(text: str, style: str) -> str:
        return f"{COLORS[style]}{text}{RESET}" if color else text

    rule = "═" * 72
    s = report.stats
    events = " · ".join(f"{report.event_counts[k]:,} {label}"
                        for k, label in EVENT_LABELS.items() if report.event_counts.get(k))
    out = [
        rule, c("  LOG ANALYSIS REPORT", "bold"), rule,
        f"  Files:       {', '.join(report.files)}",
        f"  Time range:  {_fmt_time(report.start)} → {_fmt_time(report.end)}",
        f"  Lines:       {s.total_lines:,} read · {s.parsed:,} security events · "
        f"{s.ignored:,} other · {s.unrecognised:,} unrecognised",
        f"  Events:      {events or 'none'}",
        f"  Unique IPs:  {report.unique_ips:,}"
        + (f" ({report.ignored_ips} ignored)" if report.ignored_ips else ""),
        "",
    ]

    counts = severity_counts(report.alerts)
    summary = " · ".join(c(f"{n} {sev}", sev) if n else f"{n} {sev}" for sev, n in counts.items())
    out += [c(f"  ALERTS ({len(report.alerts)})", "bold") + f"   {summary}", ""]
    if not report.alerts:
        out.append("  No suspicious activity found with the current thresholds.")

    wrap = textwrap.TextWrapper(width=72, initial_indent=" " * 13, subsequent_indent=" " * 13)
    for alert in report.alerts:
        tag = f"[{alert.severity.upper()}]".ljust(11)
        out.append(f"  {c(tag, alert.severity)}{c(alert.title, 'bold')}")
        out.append(" " * 13 + c(f"IP {alert.ip} · {_span(alert)} · {_plural(alert.count, 'event')}", "dim"))
        out.extend(wrap.wrap(alert.description))
        out.append(" " * 13 + c(f"MITRE ATT&CK: {alert.mitre}", "dim"))
        for line in alert.evidence[:max_evidence]:
            shown = line if len(line) <= 110 else line[:107] + "..."
            out.append(" " * 15 + c(shown, "dim"))
        out.append("")

    if report.top_failed_login_ips:
        out.append(c("  TOP SOURCES OF FAILED LOGINS", "bold"))
        out += [f"    {ip:<40} {n:>7,}" for ip, n in report.top_failed_login_ips]
        out.append("")
    if report.top_web_ips:
        out.append(c("  BUSIEST WEB CLIENTS", "bold"))
        out += [f"    {ip:<40} {n:>7,}" for ip, n in report.top_web_ips]
        if report.status_classes:
            out.append("    Responses: " + " · ".join(f"{k} {v:,}" for k, v in report.status_classes.items()))
        out.append("")
    out.append(rule)
    return "\n".join(out)


# --- JSON -------------------------------------------------------------------------

def render_json(report: Report) -> str:
    data = asdict(report)
    data["severity_counts"] = severity_counts(report.alerts)
    return json.dumps(data, indent=2, default=lambda o: o.isoformat() if isinstance(o, datetime) else str(o))


# --- HTML -------------------------------------------------------------------------
# Every value from the logs is passed through html.escape(). Logs are attacker-
# controlled input: an XSS payload in a request path would otherwise run in the
# browser of whoever opens this report.

HTML_STYLE = """
:root{--bg:#0d1117;--panel:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;
--critical:#ff5c7a;--high:#ff8b3d;--medium:#e3b341;--low:#58a6ff;--ok:#3fb950}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:32px 24px 64px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:36px 0 12px}
.sub{color:var(--muted);margin:0 0 24px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:14px 16px}
.card .n{font-size:28px;font-weight:700}.card .l{color:var(--muted);font-size:13px}
.card.critical .n{color:var(--critical)}.card.high .n{color:var(--high)}
.card.medium .n{color:var(--medium)}.card.low .n{color:var(--low)}
.alert{background:var(--panel);border:1px solid var(--border);border-left:4px solid var(--muted);
border-radius:10px;padding:16px 18px;margin-bottom:12px}
.alert.critical{border-left-color:var(--critical)}.alert.high{border-left-color:var(--high)}
.alert.medium{border-left-color:var(--medium)}.alert.low{border-left-color:var(--low)}
.alert h3{margin:0 0 4px;font-size:16px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.badge{font-size:11px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;padding:2px 8px;
border-radius:999px;color:#0d1117}
.badge.critical{background:var(--critical)}.badge.high{background:var(--high)}
.badge.medium{background:var(--medium)}.badge.low{background:var(--low)}
.meta{color:var(--muted);font-size:13px;margin-bottom:8px}
.mitre{display:inline-block;font-size:12px;color:var(--muted);border:1px solid var(--border);
border-radius:6px;padding:1px 8px;margin-top:6px}
details{margin-top:8px}summary{cursor:pointer;color:var(--muted);font-size:13px}
pre{background:#0b0f14;border:1px solid var(--border);border-radius:8px;padding:10px 12px;
overflow-x:auto;font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;color:#c9d1d9;margin:8px 0 0}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);
border-radius:10px;overflow:hidden}th,td{text-align:left;padding:8px 14px;border-bottom:1px solid var(--border)}
th{color:var(--muted);font-weight:600;font-size:13px}td.num{text-align:right;font-variant-numeric:tabular-nums}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}@media(max-width:760px){.grid2{grid-template-columns:1fr}}
.bar{height:6px;background:var(--border);border-radius:3px;margin-top:4px}
.bar span{display:block;height:100%;border-radius:3px;background:var(--high)}
.none{color:var(--ok)}footer{color:var(--muted);font-size:12px;margin-top:40px}
"""


def _table(title: str, rows: list[tuple[str, int]], heading: str) -> str:
    if not rows:
        return ""
    top = max(n for _, n in rows) or 1
    body = "".join(
        f"<tr><td>{html.escape(str(ip))}<div class='bar'><span style='width:{100 * n / top:.0f}%'>"
        f"</span></div></td><td class='num'>{n:,}</td></tr>"
        for ip, n in rows)
    return (f"<div><h2>{title}</h2><table><tr><th>IP address</th><th class='num'>{heading}</th></tr>"
            f"{body}</table></div>")


def render_html(report: Report) -> str:
    e = html.escape
    s = report.stats
    counts = severity_counts(report.alerts)
    cards = "".join(
        f"<div class='card {sev}'><div class='n'>{n}</div><div class='l'>{sev.title()} alerts</div></div>"
        for sev, n in counts.items())
    cards += "".join(
        f"<div class='card'><div class='n'>{report.event_counts.get(k, 0):,}</div>"
        f"<div class='l'>{label[0].upper() + label[1:]}</div></div>"
        for k, label in EVENT_LABELS.items() if report.event_counts.get(k))
    cards += (f"<div class='card'><div class='n'>{report.unique_ips:,}</div>"
              f"<div class='l'>Unique IPs</div></div>")

    alerts_html = []
    for a in report.alerts:
        evidence = "\n".join(e(line) for line in a.evidence)
        alerts_html.append(
            f"<div class='alert {a.severity}'>"
            f"<h3><span class='badge {a.severity}'>{a.severity}</span>{e(a.title)}</h3>"
            f"<div class='meta'>IP {e(str(a.ip))} · {e(_span(a))} · {_plural(a.count, 'event')}</div>"
            f"<div>{e(a.description)}</div>"
            f"<span class='mitre'>MITRE ATT&amp;CK: {e(a.mitre)}</span>"
            f"<details><summary>Evidence ({len(a.evidence)} lines)</summary><pre>{evidence}</pre></details>"
            f"</div>")
    if not alerts_html:
        alerts_html.append("<p class='none'>No suspicious activity found with the current thresholds.</p>")

    status = " · ".join(f"{e(k)}: {v:,}" for k, v in report.status_classes.items())
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Log Analysis Report</title><style>{HTML_STYLE}</style></head>
<body><main>
<h1>Log Analysis Report</h1>
<p class="sub">{e(', '.join(report.files))} · {e(_fmt_time(report.start))} → {e(_fmt_time(report.end))}
· {s.total_lines:,} lines ({s.parsed:,} security events, {s.ignored:,} other, {s.unrecognised:,} unrecognised)</p>
<div class="cards">{cards}</div>
<h2>Alerts ({len(report.alerts)})</h2>
{''.join(alerts_html)}
<div class="grid2">
{_table("Top sources of failed logins", report.top_failed_login_ips, "Failures")}
{_table("Busiest web clients", report.top_web_ips, "Requests")}
</div>
{f'<p class="sub" style="margin-top:12px">Web responses: {status}</p>' if status else ''}
<footer>Generated by log-analyzer on {datetime.now():%Y-%m-%d %H:%M}.</footer>
</main></body></html>
"""
