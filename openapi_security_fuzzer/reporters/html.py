"""Self-contained HTML report with escaped evidence and responsive CSS."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any

from ..findings import SEVERITIES, Finding
from .base import ReportContext

SEVERITY_CLASS = {
    "critical": "sev-critical",
    "high": "sev-high",
    "medium": "sev-medium",
    "low": "sev-low",
    "info": "sev-info",
}
STYLE = """
:root {
  --bg: #0c111b; --panel: #131b2b; --panel-2: #182338; --line: #26344f;
  --text: #e6edf7; --muted: #93a4bd; --accent: #58a6ff;
  --critical: #ff5c7a; --high: #ff9f43; --medium: #f4d35e; --low: #6ee7b7; --info: #93a4bd;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
a { color: var(--accent); }
.wrap { max-width: 1180px; margin: 0 auto; padding: 32px 20px 64px; }
header.hero { border: 1px solid var(--line); background: linear-gradient(135deg, #16233b, #0f1725);
  border-radius: 14px; padding: 24px; }
h1 { margin: 0 0 6px; font-size: 26px; letter-spacing: -0.02em; }
h2 { margin: 36px 0 14px; font-size: 19px; }
h3 { margin: 0 0 8px; font-size: 16px; }
.meta { color: var(--muted); font-size: 13px; display: flex; flex-wrap: wrap; gap: 6px 18px; }
.meta code { color: var(--text); }
.grid { display: grid; gap: 12px; margin-top: 18px;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); }
.card { background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 14px 16px; }
.card .num { font-size: 26px; font-weight: 650; }
.card .label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; }
.finding { background: var(--panel); border: 1px solid var(--line); border-left-width: 4px;
  border-radius: 10px; padding: 16px 18px; margin-bottom: 14px; }
.finding.sev-critical { border-left-color: var(--critical); }
.finding.sev-high { border-left-color: var(--high); }
.finding.sev-medium { border-left-color: var(--medium); }
.finding.sev-low { border-left-color: var(--low); }
.finding.sev-info { border-left-color: var(--info); }
.row { display: flex; flex-wrap: wrap; gap: 8px 14px; align-items: center; }
.badge { border-radius: 999px; padding: 2px 9px; font-size: 11px; font-weight: 700;
  text-transform: uppercase; letter-spacing: 0.06em; }
.badge.critical { background: rgba(255,92,122,.14); color: var(--critical); }
.badge.high { background: rgba(255,159,67,.14); color: var(--high); }
.badge.medium { background: rgba(244,211,94,.14); color: var(--medium); }
.badge.low { background: rgba(110,231,183,.14); color: var(--low); }
.badge.info { background: rgba(147,164,189,.14); color: var(--info); }
.path { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; color: var(--accent); }
.muted { color: var(--muted); }
.desc { margin: 10px 0 6px; }
.remediation { color: var(--muted); font-size: 13px; }
details { margin-top: 12px; border-top: 1px dashed var(--line); padding-top: 10px; }
summary { cursor: pointer; color: var(--accent); font-size: 13px; }
.exchange { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 10px; }
@media (max-width: 760px) { .exchange { grid-template-columns: 1fr; } }
.exchange pre { background: #0a0f18; border: 1px solid var(--line); border-radius: 8px;
  padding: 10px; overflow: auto; max-height: 280px; font-size: 12px; }
table { width: 100%; border-collapse: collapse; background: var(--panel); border-radius: 10px;
  overflow: hidden; font-size: 13px; }
th, td { text-align: left; padding: 9px 11px; border-bottom: 1px solid var(--line); }
th { color: var(--muted); font-weight: 600; text-transform: uppercase;
  font-size: 11px; letter-spacing: 0.06em; }
tr:last-child td { border-bottom: 0; }
.ok { color: var(--low); } .missing { color: var(--muted); }
.empty { border: 1px dashed var(--line); border-radius: 10px; padding: 22px; color: var(--muted); }
footer { margin-top: 40px; color: var(--muted); font-size: 12px; }
"""


def _e(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _truncate(text: str, limit: int = 5000) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + "\n[truncated by report writer]"


def _render_exchange(exchange: dict[str, Any]) -> str:
    request = exchange.get("request") or {}
    response = exchange.get("response") or {}
    request_headers = "\n".join(
        f"{key}: {value}" for key, value in (request.get("headers") or {}).items()
    )
    request_body = request.get("body")
    if not isinstance(request_body, str):
        request_body = "" if request_body is None else repr(request_body)
    response_body = str(response.get("body") or "")
    status = int(response.get("status") or 0)
    tone = "ok" if 200 <= status < 300 else "missing"
    return (
        '<div class="exchange">'
        "<div>"
        f'<h4 class="muted">{_e(exchange.get("label", "request"))} request</h4>'
        f'<pre>{_e(request.get("method", ""))} {_e(request.get("url", ""))}\n'
        f"{_e(request_headers)}\n\n{_e(_truncate(request_body))}</pre>"
        "</div>"
        "<div>"
        f'<h4 class="muted">response <span class="{tone}">{status}</span></h4>'
        f"<pre>{_e(_truncate(response_body))}</pre>"
        "</div>"
        "</div>"
    )


def _render_finding(finding: Finding) -> str:
    evidence = "".join(
        _render_exchange(exchange)
        for exchange in finding.evidence
        if isinstance(exchange, dict)
    )
    details = (
        f"<details><summary>Raw request and response evidence "
        f"({len(finding.evidence)})</summary>{evidence}</details>"
        if evidence
        else ""
    )
    return (
        f'<article class="finding {SEVERITY_CLASS[finding.severity]}" id="finding-{_e(finding.fingerprint)}">'
        '<div class="row">'
        f'<span class="badge {_e(finding.severity)}">{_e(finding.severity)}</span>'
        f"<strong>{_e(finding.title)}</strong>"
        f'<span class="path">{_e(finding.method)} {_e(finding.path)}</span>'
        f'<span class="muted">confidence: {_e(finding.confidence)}</span>'
        "</div>"
        f'<p class="desc">{_e(finding.description)}</p>'
        f'<p class="remediation"><strong>Remediation:</strong> {_e(finding.remediation)}</p>'
        f'<p class="muted">rule {_e(finding.rule_id)} · identity {_e(finding.identity)} · '
        f"parameter {_e(finding.parameter or 'n/a')} · {_e(finding.location)}</p>"
        f"{details}"
        "</article>"
    )


def render_html(context: ReportContext) -> str:
    totals = context.severity_totals
    cards = "".join(
        f'<div class="card"><div class="num">{totals.get(severity, 0)}</div>'
        f'<div class="label">{_e(severity)}</div></div>'
        for severity in SEVERITIES
    )
    findings_html = (
        "".join(_render_finding(finding) for finding in context.findings)
        if context.findings
        else '<div class="empty">No findings were confirmed for this campaign.</div>'
    )
    endpoint_rows = []
    for endpoint in context.endpoints:
        state = "yes" if endpoint.get("probed") else "no"
        endpoint_rows.append(
            "<tr>"
            f"<td>{_e(endpoint.get('execution_index', ''))}</td>"
            f"<td>{_e(endpoint.get('method', ''))}</td>"
            f"<td><code>{_e(endpoint.get('path', ''))}</code></td>"
            f"<td>{_e(endpoint.get('mutation_count', 0))}</td>"
            f"<td>{_e(endpoint.get('request_count', 0))}</td>"
            f"<td>{_e('required' if endpoint.get('auth_required') else 'none')}</td>"
            f'<td class="{"ok" if endpoint.get("probed") else "missing"}">{state}</td>'
            "</tr>"
        )
    endpoints_html = (
        "<table><thead><tr><th>#</th><th>Method</th><th>Path</th><th>Mutations</th>"
        "<th>Requests</th><th>Auth</th><th>Probed</th></tr></thead><tbody>"
        + "".join(endpoint_rows)
        + "</tbody></table>"
        if endpoint_rows
        else '<div class="empty">No operations were discovered in the specification.</div>'
    )
    stats = context.stats
    meta = (
        f'<span>target <code>{_e(context.target_url)}</code></span>'
        f"<span>spec <code>{_e(context.spec_name)}</code></span>"
        f"<span>campaign <code>{_e(context.campaign_id)}</code></span>"
        f"<span>requests {_e(stats.get('requests', 0))}</span>"
        f"<span>coverage {_e(stats.get('coverage_percent', 0))}%</span>"
        f"<span>started {_e(context.started_at)}</span>"
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{_e(context.campaign_name)} · API security report</title>
<style>{STYLE}</style>
</head>
<body>
<div class="wrap">
<header class="hero">
<h1>{_e(context.campaign_name)}</h1>
<div class="meta">{meta}</div>
<div class="grid">
<div class="card"><div class="num">{len(context.findings)}</div>
<div class="label">findings</div></div>
{cards}
<div class="card"><div class="num">{_e(stats.get('coverage_percent', 0))}%</div>
<div class="label">coverage</div></div>
</div>
</header>
<h2>Coverage</h2>
{endpoints_html}
<h2>Findings</h2>
{findings_html}
<footer>Generated by openapi-security-fuzzer. Evidence is redacted for credential-bearing headers.</footer>
</div>
</body>
</html>
"""


def write_html(context: ReportContext, path: str | Path) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(render_html(context), encoding="utf-8")
    return destination


__all__ = ["render_html", "write_html"]
