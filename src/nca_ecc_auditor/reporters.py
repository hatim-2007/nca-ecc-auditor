"""Interactive HTML, Markdown, and JSON compliance report generators for NCA-ECC-Auditor."""

from __future__ import annotations

import html
import json

from .models import ComplianceReport, ControlStatus


def format_json(report: ComplianceReport) -> str:
    """Serialize ComplianceReport to formatted JSON."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def format_markdown(report: ComplianceReport) -> str:
    """Render ComplianceReport as a GRC Markdown compliance report."""
    counts = report.status_counts()
    lines: list[str] = [
        "# Saudi NCA ECC Compliance & Hardening Audit Report",
        "",
        f"- **System:** `{report.system_name}`",
        f"- **Target File:** `{report.target}`",
        f"- **Framework:** Saudi NCA Essential Cybersecurity Controls (ECC)",
        f"- **Generated (UTC):** `{report.generated_at}`",
        f"- **Overall Compliance:** `{report.compliance_percentage}%` (**{report.compliance_grade}**)",
        f"- **Controls Summary:** `{counts['PASS']} PASS` | `{counts['PARTIAL']} PARTIAL` | `{counts['FAIL']} FAIL` | `{counts['N/A']} N/A`",
        "",
        "## Compliance by NCA ECC Domain",
        "",
        "| NCA ECC Domain | Passed | Partial | Failed | Applicable | Compliance % |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]

    for dom in report.domain_summary():
        lines.append(
            f"| {dom['domain']} | {dom['passed']} | {dom['partial']} | {dom['failed']} | {dom['total']} | {dom['compliance_percentage']}% |"
        )
    lines.append("")

    gaps = [r for r in report.results if r.status in {ControlStatus.FAIL, ControlStatus.PARTIAL}]
    if gaps:
        lines.extend(["## Identified Gaps & Remediation Steps", ""])
        for idx, item in enumerate(gaps, start=1):
            lines.extend(
                [
                    f"### {idx}. [{item.status.value} / {item.severity.value}] {item.title} (`{item.control_id}` — {item.nca_reference})",
                    "",
                    f"- **Domain:** {item.domain}",
                    f"- **Observed:** `{item.observed}`",
                    f"- **Expected:** `{item.expected}`",
                    f"- **Remediation:** {item.remediation}",
                    "",
                ]
            )
    else:
        lines.extend(
            [
                "## Identified Gaps",
                "",
                "Zero compliance gaps detected. All applicable NCA ECC controls passed.",
                "",
            ]
        )

    lines.extend(
        [
            "## Full Control Assessment Matrix",
            "",
            "| Control ID | NCA Ref | Status | Severity | Title | Observed |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for r in report.results:
        lines.append(
            f"| `{r.control_id}` | {r.nca_reference} | **{r.status.value}** | {r.severity.value} | {r.title} | `{r.observed.replace('|', '/')}` |"
        )
    lines.append("")
    return "\n".join(lines)


def format_html(report: ComplianceReport) -> str:
    """Render a standalone interactive HTML compliance dashboard with safe HTML escaping."""
    counts = report.status_counts()
    pct = report.compliance_percentage
    if pct >= 90.0:
        accent = "#22c55e"
    elif pct >= 70.0:
        accent = "#eab308"
    else:
        accent = "#ef4444"

    domain_cards = []
    for dom in report.domain_summary():
        dpct = dom["compliance_percentage"]
        bar_color = "#22c55e" if dpct >= 90 else ("#eab308" if dpct >= 70 else "#ef4444")
        domain_cards.append(
            f"""
            <div class="dom-card">
              <div class="dom-header">
                <span>{html.escape(dom['domain'])}</span>
                <strong>{dpct}%</strong>
              </div>
              <div class="bar-track"><div class="bar-fill" style="width:{dpct}%; background:{bar_color};"></div></div>
              <div class="muted">{dom['passed']} pass &bull; {dom['partial']} partial &bull; {dom['failed']} fail</div>
            </div>
            """
        )

    domain_options = "\n".join(
        f'<option value="{html.escape(d["domain"])}">{html.escape(d["domain"])}</option>'
        for d in report.domain_summary()
    )

    rows = []
    for r in report.results:
        st_val = html.escape(r.status.value)
        st_cls = r.status.value.lower().replace("/", "")
        rows.append(
            f"""
            <tr data-status="{st_val}" data-domain="{html.escape(r.domain)}">
              <td><span class="badge st-{st_cls}">{st_val}</span></td>
              <td><code>{html.escape(r.control_id)}</code><div class="muted">{html.escape(r.nca_reference)}</div></td>
              <td><strong>{html.escape(r.title)}</strong><div class="muted">{html.escape(r.domain)}</div></td>
              <td><code>{html.escape(r.observed)}</code></td>
              <td><code>{html.escape(r.expected)}</code></td>
              <td>{html.escape(r.remediation)}</td>
            </tr>
            """
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NCA ECC Compliance Report — {html.escape(report.system_name)}</title>
  <style>
    :root {{ --bg: #0f172a; --card: #1e293b; --border: #334155; --text: #f1f5f9; --muted: #94a3b8; }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 24px; }}
    .container {{ max-width: 1320px; margin: 0 auto; }}
    header {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 16px; }}
    h1 {{ margin: 0; font-size: 1.55rem; }}
    h2 {{ font-size: 1.05rem; margin: 22px 0 10px; color: #cbd5e1; }}
    .muted {{ color: var(--muted); font-size: 0.82rem; margin-top: 4px; }}
    .score-pill {{ padding: 10px 18px; border-radius: 10px; font-weight: 700; background: {accent}22; border: 1px solid {accent}; color: {accent}; }}
    .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin: 18px 0; }}
    .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }}
    .card .label {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; }}
    .card .value {{ font-size: 1.6rem; font-weight: 700; margin-top: 4px; }}
    .dom-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; }}
    .dom-card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }}
    .dom-header {{ display: flex; justify-content: space-between; font-size: 0.88rem; margin-bottom: 8px; }}
    .bar-track {{ height: 8px; background: #0f172a; border-radius: 999px; overflow: hidden; }}
    .bar-fill {{ height: 100%; border-radius: 999px; }}
    .controls {{ display: flex; gap: 12px; flex-wrap: wrap; margin: 18px 0; }}
    select, input {{ background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; font-size: 0.9rem; }}
    table {{ width: 100%; border-collapse: collapse; background: var(--card); border-radius: 10px; overflow: hidden; }}
    th, td {{ padding: 12px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; font-size: 0.86rem; }}
    th {{ background: #0b1220; color: var(--muted); text-transform: uppercase; font-size: 0.74rem; }}
    code {{ background: #0b1220; padding: 2px 6px; border-radius: 4px; font-size: 0.8rem; word-break: break-word; }}
    .badge {{ padding: 3px 8px; border-radius: 6px; font-weight: 700; font-size: 0.74rem; display: inline-block; }}
    .st-pass {{ background: #22c55e33; color: #86efac; }}
    .st-fail {{ background: #ef444433; color: #fca5a5; }}
    .st-partial {{ background: #eab30833; color: #fde047; }}
    .st-na {{ background: #64748b33; color: #cbd5e1; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Saudi NCA ECC Compliance &amp; Hardening Report</h1>
        <div class="muted">System: <strong>{html.escape(report.system_name)}</strong> &bull; Target: <code>{html.escape(report.target)}</code> &bull; Generated: {html.escape(report.generated_at)}</div>
      </div>
      <div class="score-pill">{pct}% ({html.escape(report.compliance_grade)})</div>
    </header>

    <section class="cards">
      <div class="card"><div class="label">Applicable Controls</div><div class="value">{report.applicable_count}</div></div>
      <div class="card"><div class="label">Passed</div><div class="value" style="color:#4ade80">{counts['PASS']}</div></div>
      <div class="card"><div class="label">Partial</div><div class="value" style="color:#facc15">{counts['PARTIAL']}</div></div>
      <div class="card"><div class="label">Failed (Gaps)</div><div class="value" style="color:#f87171">{counts['FAIL']}</div></div>
    </section>

    <h2>Compliance by NCA ECC Domain</h2>
    <section class="dom-grid">
      {"".join(domain_cards)}
    </section>

    <section class="controls">
      <select id="statusFilter" onchange="filterControls()">
        <option value="">All Statuses</option>
        <option value="FAIL">FAIL (Gaps)</option>
        <option value="PARTIAL">PARTIAL</option>
        <option value="PASS">PASS</option>
        <option value="N/A">N/A</option>
      </select>
      <select id="domainFilter" onchange="filterControls()">
        <option value="">All NCA ECC Domains</option>
        {domain_options}
      </select>
      <input id="searchBox" type="text" placeholder="Search controls, NCA refs, remediation..." oninput="filterControls()" />
    </section>

    <table id="controlsTable">
      <thead>
        <tr>
          <th>Status</th>
          <th>Control / Ref</th>
          <th>Requirement</th>
          <th>Observed</th>
          <th>Expected</th>
          <th>Remediation</th>
        </tr>
      </thead>
      <tbody>
        {"".join(rows)}
      </tbody>
    </table>
  </div>

  <script>
    function filterControls() {{
      const st = document.getElementById('statusFilter').value;
      const dom = document.getElementById('domainFilter').value;
      const q = document.getElementById('searchBox').value.toLowerCase();
      document.querySelectorAll('#controlsTable tbody tr').forEach(row => {{
        const rSt = row.getAttribute('data-status') || '';
        const rDom = row.getAttribute('data-domain') || '';
        const show = (!st || rSt === st) && (!dom || rDom === dom) && (!q || row.textContent.toLowerCase().includes(q));
        row.style.display = show ? '' : 'none';
      }});
    }}
  </script>
</body>
</html>
"""
