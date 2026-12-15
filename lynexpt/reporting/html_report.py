from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lynexpt import __version__
from lynexpt.models.asset import Asset
from lynexpt.models.endpoint import Endpoint
from lynexpt.models.finding import Finding
from lynexpt.models.observation import Observation
from lynexpt.models.scan import Scan, ScanStage
from lynexpt.models.service import Service
from lynexpt.models.target import Target


async def generate_html_report(scan_id: int, session: AsyncSession, output_dir: Path) -> Path:
    scan = await session.get(Scan, scan_id)
    if not scan:
        raise ValueError(f"Scan {scan_id} not found")
    target = await session.get(Target, scan.target_id)

    assets_result = await session.execute(select(Asset).where(Asset.target_id == scan.target_id))
    assets = assets_result.scalars().all()

    services_result = await session.execute(select(Service).where(Service.scan_id == scan_id))
    services = services_result.scalars().all()

    endpoints_result = await session.execute(select(Endpoint).where(Endpoint.scan_id == scan_id))
    endpoints = endpoints_result.scalars().all()

    observations_result = await session.execute(
        select(Observation).where(Observation.scan_id == scan_id)
    )
    observations = observations_result.scalars().all()

    # Only real security findings — not service/observation noise
    findings_result = await session.execute(
        select(Finding).where(Finding.scan_id == scan_id).order_by(Finding.severity)
    )
    findings = findings_result.scalars().all()

    stages_result = await session.execute(select(ScanStage).where(ScanStage.scan_id == scan_id))
    stages = stages_result.scalars().all()

    sev_counts = {
        s: sum(1 for f in findings if f.severity.value == s)
        for s in ["critical", "high", "medium", "low", "info"]
    }
    SEV_COLORS = {
        "critical": "#ef4444",
        "high": "#f97316",
        "medium": "#eab308",
        "low": "#22c55e",
        "info": "#3b82f6",
    }

    findings_html = ""
    for f in findings:
        color = SEV_COLORS.get(f.severity.value, "#64748b")
        findings_html += f"""
        <div style="border:1px solid #2d3147;border-left:4px solid {color};border-radius:8px;padding:16px;margin-bottom:12px;background:#1a1d27">
          <div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:8px">
            <h3 style="margin:0;font-size:15px;color:#e2e8f0">{_esc(f.title)}</h3>
            <span style="background:{color}22;color:{color};padding:2px 10px;border-radius:9999px;font-size:11px;font-weight:700;text-transform:uppercase;margin-left:12px;white-space:nowrap">{f.severity.value}</span>
          </div>
          <p style="margin:4px 0;font-size:12px;color:#64748b">Tool: {_esc(f.tool)} · Host: {_esc(f.host or "—")}</p>
          {"<p style='margin:4px 0;font-size:12px;color:#ef4444'>CVE: " + _esc(f.cve) + "</p>" if f.cve else ""}
          {"<p style='margin:8px 0 0;font-size:13px;color:#94a3b8'>" + _esc(f.description or "") + "</p>" if f.description else ""}
        </div>"""

    assets_html = "".join(
        f"<tr><td style='padding:8px 12px;font-family:monospace;font-size:13px'>{_esc(a.hostname or a.ip_address or '—')}</td>"
        f"<td style='padding:8px 12px;color:#94a3b8;font-size:12px'>{a.asset_type.value}</td>"
        f"<td style='padding:8px 12px;color:#94a3b8;font-size:12px'>{_esc(a.source or '—')}</td>"
        f"<td style='padding:8px 12px;font-size:12px;color:{'#22c55e' if a.in_scope else '#ef4444'}'>{'&#10003;' if a.in_scope else '&#10007;'}</td></tr>"
        for a in assets
    )

    services_html = "".join(
        f"<tr>"
        f"<td style='padding:8px 12px;font-family:monospace;font-size:13px'>{s.port}/{s.protocol}</td>"
        f"<td style='padding:8px 12px;color:#94a3b8;font-size:12px'>{_esc(s.service_name or '—')}</td>"
        f"<td style='padding:8px 12px;color:#94a3b8;font-size:12px'>{_esc(s.product or '—')}</td>"
        f"<td style='padding:8px 12px;color:#94a3b8;font-size:12px'>{_esc(s.version or '—')}</td>"
        f"<td style='padding:8px 12px;font-size:12px;color:{'#22c55e' if s.state == 'open' else '#94a3b8'}'>{_esc(s.state)}</td>"
        f"</tr>"
        for s in services
    )

    endpoints_html = "".join(
        f"<tr>"
        f"<td style='padding:8px 12px;font-family:monospace;font-size:12px;word-break:break-all'>{_esc(e.url)}</td>"
        f"<td style='padding:8px 12px;font-size:12px;color:#94a3b8'>{e.status_code or '—'}</td>"
        f"<td style='padding:8px 12px;font-size:12px;color:#94a3b8'>{_esc(e.title or '—')}</td>"
        f"<td style='padding:8px 12px;font-size:12px;color:#94a3b8'>{_esc(e.web_server or '—')}</td>"
        f"</tr>"
        for e in endpoints
    )

    obs_type_colors = {
        "open_port": "#3b82f6",
        "technology": "#a78bfa",
        "http_endpoint": "#22c55e",
        "content_exposure": "#eab308",
        "missing_header": "#f97316",
        "server_banner": "#64748b",
    }
    observations_html = "".join(
        f"<tr>"
        f"<td style='padding:8px 12px;font-size:13px;color:#e2e8f0'>{_esc(o.title)}</td>"
        f"<td style='padding:8px 12px;font-size:12px'>"
        f"<span style='color:{obs_type_colors.get(o.observation_type.value, '#64748b')};font-size:11px;font-weight:600;text-transform:uppercase'>"
        f"{o.observation_type.value.replace('_', ' ')}</span></td>"
        f"<td style='padding:8px 12px;font-size:12px;color:#64748b'>{_esc(o.tool)}</td>"
        f"<td style='padding:8px 12px;font-size:12px;color:#94a3b8'>{_esc(o.description or '—')[:100]}</td>"
        f"</tr>"
        for o in observations
    )

    pipeline_html = "".join(
        f"<div style='display:flex;align-items:center;gap:12px;padding:8px 0;border-bottom:1px solid #2d3147'>"
        f"<span style='color:{'#22c55e' if s.status.value == 'completed' else '#a78bfa' if s.status.value == 'running' else '#ef4444' if s.status.value == 'failed' else '#64748b'};font-size:16px'>"
        f"{'&#10003;' if s.status.value == 'completed' else '&#9679;' if s.status.value == 'running' else '&#10007;' if s.status.value == 'failed' else '&#9675;'}</span>"
        f"<span style='font-size:14px;color:#e2e8f0;text-transform:capitalize'>{_esc(s.name.replace('_', ' '))}</span>"
        f"{'<span style="font-size:11px;color:#64748b;margin-left:auto">' + format(s.execution_time, '.1f') + 's</span>' if s.execution_time else ''}"
        f"</div>"
        for s in stages
    )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>LynexPT Report – Scan #{scan_id}</title>
  <style>
    body{{background:#0f1117;color:#e2e8f0;font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;margin:0;padding:0}}
    .container{{max-width:960px;margin:0 auto;padding:32px 24px}}
    h1,h2,h3{{margin:0 0 8px}}
    .header{{background:#1a1d27;border-bottom:1px solid #2d3147;padding:24px;margin-bottom:32px;border-radius:12px}}
    .stat-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px;margin-bottom:32px}}
    .stat-card{{background:#1a1d27;border:1px solid #2d3147;border-radius:10px;padding:16px;text-align:center}}
    .stat-value{{font-size:28px;font-weight:700;margin:4px 0}}
    .stat-label{{font-size:11px;color:#64748b;text-transform:uppercase;letter-spacing:.05em}}
    .section{{margin-bottom:32px}}
    .section-title{{font-size:18px;font-weight:600;color:#e2e8f0;margin-bottom:16px;padding-bottom:8px;border-bottom:1px solid #2d3147}}
    table{{width:100%;border-collapse:collapse;background:#1a1d27;border-radius:10px;overflow:hidden}}
    th{{background:#13151f;padding:10px 12px;text-align:left;font-size:11px;color:#64748b;text-transform:uppercase;letter-spacing:.05em}}
    tr:hover{{background:rgba(255,255,255,0.03)}}
    .footer{{margin-top:48px;padding-top:16px;border-top:1px solid #2d3147;font-size:12px;color:#64748b;text-align:center}}
    .notice{{background:#1e1b2e;border:1px solid #4c1d95;border-radius:8px;padding:12px 16px;margin-bottom:24px;font-size:13px;color:#c4b5fd}}
  </style>
</head>
<body>
<div class="container">
  <div class="header">
    <div style="display:flex;justify-content:space-between;align-items:center">
      <div>
        <h1 style="font-size:24px;color:#a78bfa;letter-spacing:.1em">Lynex<span style="color:#fff">PT</span></h1>
        <p style="color:#64748b;margin:4px 0 0;font-size:13px">Authorized Penetration Testing Report</p>
      </div>
      <div style="text-align:right">
        <p style="font-size:13px;color:#94a3b8">Scan #{scan_id}</p>
        <p style="font-size:12px;color:#64748b">Generated: {datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")}</p>
      </div>
    </div>
  </div>

  <div class="section">
    <h2 class="section-title">Executive Summary</h2>
    <p style="color:#94a3b8;font-size:14px">
      This report documents the findings from an authorized penetration test of
      <strong style="color:#e2e8f0">{_esc(target.target if target else "Unknown")}</strong>
      ({_esc(target.name if target else "—")}). The scan was conducted using LynexPT, an authorized
      penetration testing orchestration platform, with the target owner's explicit authorization.
    </p>
  </div>

  <div class="stat-grid">
    <div class="stat-card"><div class="stat-value">{len(assets)}</div><div class="stat-label">Assets</div></div>
    <div class="stat-card"><div class="stat-value" style="color:#3b82f6">{len(services)}</div><div class="stat-label">Services</div></div>
    <div class="stat-card"><div class="stat-value" style="color:#22c55e">{len(endpoints)}</div><div class="stat-label">Endpoints</div></div>
    <div class="stat-card"><div class="stat-value" style="color:#a78bfa">{len(observations)}</div><div class="stat-label">Observations</div></div>
    <div class="stat-card"><div class="stat-value">{len(findings)}</div><div class="stat-label">Findings</div></div>
    <div class="stat-card" style="border-color:#ef4444;"><div class="stat-value" style="color:#ef4444">{sev_counts["critical"]}</div><div class="stat-label">Critical</div></div>
    <div class="stat-card"><div class="stat-value" style="color:#f97316">{sev_counts["high"]}</div><div class="stat-label">High</div></div>
    <div class="stat-card"><div class="stat-value" style="color:#eab308">{sev_counts["medium"]}</div><div class="stat-label">Medium</div></div>
  </div>

  <div class="notice">
    &#9432; <strong>Report structure:</strong> Services and Observations represent discovered facts (open ports, technologies, HTTP endpoints).
    Security Findings represent confirmed vulnerabilities and misconfigurations. Open ports are not automatically vulnerabilities.
  </div>

  <div class="section">
    <h2 class="section-title">Target Information</h2>
    <table>
      <tr><th style="width:160px">Field</th><th>Value</th></tr>
      <tr><td style="padding:10px 12px;color:#64748b;font-size:13px">Target</td><td style="padding:10px 12px;font-family:monospace;font-size:13px">{_esc(target.target if target else "—")}</td></tr>
      <tr><td style="padding:10px 12px;color:#64748b;font-size:13px">Name</td><td style="padding:10px 12px;font-size:13px">{_esc(target.name if target else "—")}</td></tr>
      <tr><td style="padding:10px 12px;color:#64748b;font-size:13px">Type</td><td style="padding:10px 12px;font-size:13px">{target.target_type.value if target else "—"}</td></tr>
      <tr><td style="padding:10px 12px;color:#64748b;font-size:13px">Scope</td><td style="padding:10px 12px;font-family:monospace;font-size:13px">{_esc(target.scope or "Default (target only)")}</td></tr>
      <tr><td style="padding:10px 12px;color:#64748b;font-size:13px">Authorized</td><td style="padding:10px 12px;font-size:13px;color:{"#22c55e" if (target and target.authorized) else "#ef4444"}">{"&#10003; Yes" if (target and target.authorized) else "&#10007; No"}</td></tr>
    </table>
  </div>

  <div class="section">
    <h2 class="section-title">Pipeline Execution</h2>
    <div style="background:#1a1d27;border:1px solid #2d3147;border-radius:10px;padding:16px">
      {pipeline_html}
    </div>
  </div>

  <div class="section">
    <h2 class="section-title">Assets Discovered ({len(assets)})</h2>
    <table>
      <tr><th>Hostname / IP</th><th>Type</th><th>Source</th><th>In Scope</th></tr>
      {assets_html if assets_html else '<tr><td colspan="4" style="padding:16px;text-align:center;color:#64748b">No assets discovered</td></tr>'}
    </table>
  </div>

  <div class="section">
    <h2 class="section-title">Services — Open Ports ({len(services)})</h2>
    <p style="font-size:13px;color:#64748b;margin-bottom:12px">Open network services discovered by Nmap. These are informational — review individually for security implications.</p>
    <table>
      <tr><th>Port/Protocol</th><th>Service</th><th>Product</th><th>Version</th><th>State</th></tr>
      {services_html if services_html else '<tr><td colspan="5" style="padding:16px;text-align:center;color:#64748b">No services discovered</td></tr>'}
    </table>
  </div>

  <div class="section">
    <h2 class="section-title">Web Endpoints ({len(endpoints)})</h2>
    <table>
      <tr><th>URL</th><th>Status</th><th>Title</th><th>Server</th></tr>
      {endpoints_html if endpoints_html else '<tr><td colspan="4" style="padding:16px;text-align:center;color:#64748b">No endpoints discovered</td></tr>'}
    </table>
  </div>

  <div class="section">
    <h2 class="section-title">Observations ({len(observations)})</h2>
    <p style="font-size:13px;color:#64748b;margin-bottom:12px">Scanner-detected facts that are not automatically vulnerabilities. May inform further investigation.</p>
    <table>
      <tr><th>Title</th><th>Type</th><th>Tool</th><th>Detail</th></tr>
      {observations_html if observations_html else '<tr><td colspan="4" style="padding:16px;text-align:center;color:#64748b">No observations recorded</td></tr>'}
    </table>
  </div>

  <div class="section">
    <h2 class="section-title">Security Findings ({len(findings)})</h2>
    <p style="font-size:13px;color:#64748b;margin-bottom:12px">Confirmed vulnerabilities and security misconfigurations requiring remediation.</p>
    {findings_html if findings_html else '<div style="background:#1a1d27;border:1px solid #2d3147;border-radius:8px;padding:24px;text-align:center;color:#64748b">No security findings</div>'}
  </div>

  <div class="footer">
    Generated by LynexPT v{__version__} · {datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")} · Authorized Testing Only
  </div>
</div>
</body>
</html>"""

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / f"scan_{scan_id}_report.html"
    output_path.write_text(html)
    return output_path


def _esc(text: str) -> str:
    """HTML escape."""
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )
