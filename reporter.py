"""
jscrawl — HTML Report Generator
Produces a self-contained, dark-mode HTML report with filterable findings table.
"""

import html
import json
import os
from datetime import datetime


def _escape(s) -> str:
    """HTML-escape a value."""
    return html.escape(str(s) if s is not None else "")


def _confidence_badge(score: int) -> str:
    """Return an HTML badge span for a confidence score."""
    BADGE = {
        5: ("#ef4444", "CONFIRMED",    "5/5"),
        4: ("#f97316", "HIGH",         "4/5"),
        3: ("#eab308", "MEDIUM",       "3/5"),
        2: ("#3b82f6", "LOW",          "2/5"),
        1: ("#94a3b8", "VERY LOW",     "1/5"),
        0: ("#64748b", "INFO",         "0/5"),
    }
    score = max(0, min(5, score))
    color, label, dots = BADGE[score]
    filled = "●" * score + "○" * (5 - score)
    return (
        f'<span class="badge" style="background:{color}22;color:{color};border:1px solid {color}55;">'
        f'{dots} {label} <span class="dots">{filled}</span>'
        f'</span>'
    )


def _category_badge(cat: str) -> str:
    CRED_CATS = {
        "Cloud Credentials", "Auth Token", "Payment Credentials",
        "Communication API", "Database Credentials", "Hardcoded Credentials",
        "Cryptographic Material", "Package Registry",
    }
    if cat in CRED_CATS:
        return f'<span class="cat-badge cred">🔑 {_escape(cat)}</span>'
    return f'<span class="cat-badge vuln">⚠️ {_escape(cat)}</span>'


def generate_html_report(scan_results, crawl_results=None, output_path="jscrawl_report.html"):
    """
    Generate a self-contained HTML report from ScanResults.

    Args:
        scan_results:  ScanResults dataclass instance
        crawl_results: optional dict from JSCrawler.get_results()
        output_path:   path to write the .html file
    """
    findings = scan_results.findings
    total = scan_results.total_findings
    cred_count = scan_results.credential_count
    vuln_count = scan_results.vuln_count
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    target = crawl_results.get("target", "—") if crawl_results else "—"
    pages = crawl_results.get("pages_crawled", "—") if crawl_results else "—"
    js_files_crawled = len(crawl_results.get("js_files", {})) if crawl_results else "—"

    # Confidence breakdown
    conf_counts = scan_results.confidence_counts
    conf_data_labels = json.dumps([f"{s}/5" for s in range(5, -1, -1)])
    conf_data_values = json.dumps([conf_counts.get(s, 0) for s in range(5, -1, -1)])

    # Build findings rows
    rows_html = []
    for i, f in enumerate(findings):
        rel_file = os.path.basename(f.file)
        entropy_str = f"{f.entropy:.2f}" if f.entropy is not None else "—"
        flags = []
        if f.in_comment:
            flags.append('<span class="flag">in comment</span>')
        if f.in_test_file:
            flags.append('<span class="flag">test file</span>')
        flags_html = " ".join(flags)

        llm = getattr(f, "llm", None) or {}
        llm_html = ""
        if llm:
            status = _escape(getattr(f, "validation_status", "candidate").replace("_", " "))
            conf = llm.get("model_confidence", 0)
            note = _escape(llm.get("rationale", "") or llm.get("error", ""))
            llm_html = (f'<div class="remed">🧠 LLM review: <strong>{status}</strong>'
                        f' (model confidence {conf:.2f}) — {note}</div>')

        rows_html.append(f"""
        <tr class="finding-row" data-confidence="{f.confidence}" data-category="{_escape(f.category)}">
          <td class="col-conf">{_confidence_badge(f.confidence)}</td>
          <td class="col-name">
            <strong>{_escape(f.pattern_name)}</strong>
            {flags_html}
          </td>
          <td class="col-cat">{_category_badge(f.category)}</td>
          <td class="col-file">
            <code class="filepath">{_escape(rel_file)}</code>
            <span class="lineno">:{f.line}</span>
          </td>
          <td class="col-match">
            <code class="match-text">{_escape(f.matched_text[:90])}</code>
          </td>
          <td class="col-entropy">{entropy_str}</td>
          <td class="col-desc">
            <div class="desc-text">{_escape(f.description)}</div>
            <div class="remed">🔧 {_escape(f.remediation)}</div>
            {llm_html}
            <div class="context-line"><code>{_escape(f.context[:120])}</code></div>
          </td>
        </tr>""")

    rows_str = "\n".join(rows_html)

    # Unique categories for filter dropdown
    categories = sorted(set(f.category for f in findings))
    cat_options = "\n".join(
        f'<option value="{_escape(c)}">{_escape(c)}</option>' for c in categories
    )

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>JSCrawl Security Report — {_escape(target)}</title>
<style>
  :root {{
    --bg: #0f1117;
    --surface: #1a1d27;
    --surface2: #252836;
    --border: #2e3246;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #6366f1;
    --red: #ef4444;
    --orange: #f97316;
    --yellow: #eab308;
    --blue: #3b82f6;
    --green: #22c55e;
    --purple: #a855f7;
    --font-mono: 'JetBrains Mono', 'Fira Code', 'Cascadia Code', monospace;
    --font-sans: 'Inter', 'Segoe UI', system-ui, sans-serif;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    background: var(--bg);
    color: var(--text);
    font-family: var(--font-sans);
    font-size: 14px;
    line-height: 1.6;
  }}
  a {{ color: var(--accent); text-decoration: none; }}

  /* ── Header ── */
  header {{
    background: linear-gradient(135deg, #1e1b4b 0%, #0f1117 60%);
    border-bottom: 1px solid var(--border);
    padding: 32px 40px 28px;
  }}
  header .logo {{ font-size: 28px; font-weight: 800; letter-spacing: -1px; }}
  header .logo span {{ color: var(--accent); }}
  header .subtitle {{ color: var(--muted); margin-top: 4px; font-size: 13px; }}
  header .meta {{ display: flex; gap: 24px; margin-top: 16px; flex-wrap: wrap; }}
  header .meta-item {{ display: flex; flex-direction: column; }}
  header .meta-label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 1px; color: var(--muted); }}
  header .meta-value {{ font-size: 14px; font-weight: 600; }}

  /* ── Stats grid ── */
  .stats-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 16px;
    padding: 28px 40px;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
  }}
  .stat-card {{
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px;
    display: flex;
    flex-direction: column;
    gap: 4px;
    transition: border-color .2s;
  }}
  .stat-card:hover {{ border-color: var(--accent); }}
  .stat-icon {{ font-size: 24px; }}
  .stat-value {{ font-size: 32px; font-weight: 800; line-height: 1; margin-top: 4px; }}
  .stat-label {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .8px; }}
  .stat-red {{ color: var(--red); }}
  .stat-orange {{ color: var(--orange); }}
  .stat-blue {{ color: var(--blue); }}
  .stat-purple {{ color: var(--purple); }}
  .stat-green {{ color: var(--green); }}

  /* ── Confidence chart ── */
  .chart-section {{
    padding: 28px 40px;
    background: var(--bg);
    border-bottom: 1px solid var(--border);
  }}
  .chart-section h2 {{ font-size: 16px; font-weight: 700; margin-bottom: 16px; color: var(--muted); text-transform: uppercase; letter-spacing: 1px; }}
  .conf-bars {{ display: flex; flex-direction: column; gap: 10px; max-width: 600px; }}
  .conf-bar-row {{ display: flex; align-items: center; gap: 12px; }}
  .conf-bar-label {{ width: 120px; font-size: 12px; font-weight: 600; flex-shrink: 0; }}
  .conf-bar-track {{ flex: 1; background: var(--surface2); border-radius: 6px; height: 22px; overflow: hidden; }}
  .conf-bar-fill {{ height: 100%; border-radius: 6px; display: flex; align-items: center; padding-left: 8px; font-size: 11px; font-weight: 700; min-width: 24px; transition: width .6s ease; }}
  .conf-bar-count {{ width: 40px; text-align: right; font-size: 12px; color: var(--muted); }}

  /* ── Controls ── */
  .controls {{
    display: flex;
    gap: 12px;
    padding: 20px 40px;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    flex-wrap: wrap;
    align-items: center;
  }}
  .controls input, .controls select {{
    background: var(--bg);
    border: 1px solid var(--border);
    color: var(--text);
    border-radius: 8px;
    padding: 8px 14px;
    font-size: 13px;
    font-family: inherit;
    outline: none;
    transition: border-color .2s;
  }}
  .controls input {{ flex: 1; min-width: 220px; }}
  .controls input:focus, .controls select:focus {{ border-color: var(--accent); }}
  .controls label {{ font-size: 12px; color: var(--muted); }}
  .result-count {{ margin-left: auto; font-size: 12px; color: var(--muted); }}

  /* ── Table ── */
  .table-wrap {{
    padding: 0 40px 40px;
    overflow-x: auto;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    margin-top: 20px;
    font-size: 13px;
  }}
  thead th {{
    background: var(--surface2);
    color: var(--muted);
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: .8px;
    font-weight: 600;
    padding: 12px 16px;
    text-align: left;
    border-bottom: 1px solid var(--border);
    cursor: pointer;
    user-select: none;
    white-space: nowrap;
  }}
  thead th:hover {{ color: var(--text); }}
  thead th.sorted-asc::after {{ content: ' ↑'; }}
  thead th.sorted-desc::after {{ content: ' ↓'; }}
  tbody tr {{ border-bottom: 1px solid var(--border); transition: background .15s; }}
  tbody tr:hover {{ background: var(--surface2); }}
  tbody td {{ padding: 12px 16px; vertical-align: top; }}
  tbody tr.hidden {{ display: none; }}

  /* ── Badges ── */
  .badge {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 10px;
    border-radius: 20px;
    font-size: 11px;
    font-weight: 700;
    white-space: nowrap;
  }}
  .dots {{ font-size: 9px; letter-spacing: 2px; }}
  .cat-badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    font-size: 11px;
    font-weight: 600;
    white-space: nowrap;
  }}
  .cat-badge.cred {{ background: #f9731611; color: var(--orange); border: 1px solid #f9731633; }}
  .cat-badge.vuln {{ background: #6366f111; color: var(--accent); border: 1px solid #6366f133; }}
  .flag {{
    display: inline-block;
    background: #94a3b811;
    color: var(--muted);
    border: 1px solid #94a3b833;
    border-radius: 4px;
    font-size: 10px;
    padding: 1px 6px;
    margin-left: 4px;
  }}

  /* ── Cell styles ── */
  .filepath {{ color: #7dd3fc; font-family: var(--font-mono); font-size: 11px; }}
  .lineno {{ color: var(--muted); font-size: 11px; }}
  .match-text {{
    font-family: var(--font-mono);
    font-size: 11px;
    color: #fde68a;
    word-break: break-all;
    display: block;
    max-width: 220px;
  }}
  .desc-text {{ color: var(--text); margin-bottom: 4px; }}
  .remed {{ color: #86efac; font-size: 12px; margin-bottom: 4px; }}
  .context-line code {{
    font-family: var(--font-mono);
    font-size: 10px;
    color: var(--muted);
    word-break: break-all;
  }}
  .col-conf {{ width: 140px; }}
  .col-name {{ width: 200px; }}
  .col-cat {{ width: 160px; }}
  .col-file {{ width: 180px; }}
  .col-match {{ width: 220px; }}
  .col-entropy {{ width: 70px; text-align: center; color: var(--muted); font-family: var(--font-mono); font-size: 12px; }}
  .col-desc {{ min-width: 300px; }}

  /* ── Footer ── */
  footer {{
    text-align: center;
    padding: 24px;
    color: var(--muted);
    font-size: 12px;
    border-top: 1px solid var(--border);
  }}
  footer strong {{ color: var(--accent); }}

  /* ── Scrollbar ── */
  ::-webkit-scrollbar {{ width: 6px; height: 6px; }}
  ::-webkit-scrollbar-track {{ background: var(--bg); }}
  ::-webkit-scrollbar-thumb {{ background: var(--border); border-radius: 3px; }}
</style>
</head>
<body>

<header>
  <div class="logo">JS<span>Crawl</span></div>
  <div class="subtitle">JavaScript Security Scanner — Vulnerability &amp; Credentials Report</div>
  <div class="meta">
    <div class="meta-item"><span class="meta-label">Target</span><span class="meta-value">{_escape(target)}</span></div>
    <div class="meta-item"><span class="meta-label">Pages Crawled</span><span class="meta-value">{pages}</span></div>
    <div class="meta-item"><span class="meta-label">JS Files</span><span class="meta-value">{js_files_crawled}</span></div>
    <div class="meta-item"><span class="meta-label">Files Scanned</span><span class="meta-value">{scan_results.total_files}</span></div>
    <div class="meta-item"><span class="meta-label">Generated</span><span class="meta-value">{now}</span></div>
  </div>
</header>

<div class="stats-grid">
  <div class="stat-card">
    <span class="stat-icon">🎯</span>
    <span class="stat-value stat-red">{total}</span>
    <span class="stat-label">Total Findings</span>
  </div>
  <div class="stat-card">
    <span class="stat-icon">🔑</span>
    <span class="stat-value stat-orange">{cred_count}</span>
    <span class="stat-label">Credentials Found</span>
  </div>
  <div class="stat-card">
    <span class="stat-icon">⚠️</span>
    <span class="stat-value stat-purple">{vuln_count}</span>
    <span class="stat-label">Vulnerabilities</span>
  </div>
  <div class="stat-card">
    <span class="stat-icon">🔴</span>
    <span class="stat-value stat-red">{conf_counts.get(5, 0) + conf_counts.get(4, 0)}</span>
    <span class="stat-label">High Confidence (4-5)</span>
  </div>
  <div class="stat-card">
    <span class="stat-icon">🟡</span>
    <span class="stat-value stat-orange" style="color:var(--yellow)">{conf_counts.get(3, 0)}</span>
    <span class="stat-label">Medium Confidence (3)</span>
  </div>
  <div class="stat-card">
    <span class="stat-icon">🔵</span>
    <span class="stat-value stat-blue">{conf_counts.get(2, 0) + conf_counts.get(1, 0) + conf_counts.get(0, 0)}</span>
    <span class="stat-label">Low / Info (0-2)</span>
  </div>
</div>

<div class="chart-section">
  <h2>Confidence Distribution</h2>
  <div class="conf-bars" id="conf-bars"></div>
</div>

<div class="controls">
  <input type="text" id="search-input" placeholder="🔍  Search findings, files, categories...">
  <select id="conf-filter">
    <option value="">All Confidence Levels</option>
    <option value="5">5/5 — Confirmed</option>
    <option value="4">4/5 — High</option>
    <option value="3">3/5 — Medium</option>
    <option value="2">2/5 — Low</option>
    <option value="1">1/5 — Very Low</option>
    <option value="0">0/5 — Informational</option>
  </select>
  <select id="cat-filter">
    <option value="">All Categories</option>
    {cat_options}
  </select>
  <select id="type-filter">
    <option value="">All Types</option>
    <option value="cred">🔑 Credentials Only</option>
    <option value="vuln">⚠️ Vulnerabilities Only</option>
  </select>
  <span class="result-count" id="result-count">{total} findings</span>
</div>

<div class="table-wrap">
  <table id="findings-table">
    <thead>
      <tr>
        <th data-col="0" onclick="sortTable(0)">Confidence</th>
        <th data-col="1" onclick="sortTable(1)">Finding</th>
        <th data-col="2" onclick="sortTable(2)">Category</th>
        <th data-col="3" onclick="sortTable(3)">File : Line</th>
        <th>Matched Text</th>
        <th data-col="5" onclick="sortTable(5)">Entropy</th>
        <th>Description &amp; Remediation</th>
      </tr>
    </thead>
    <tbody id="findings-body">
      {rows_str}
    </tbody>
  </table>
</div>

<footer>
  Generated by <strong>JSCrawl</strong> — JavaScript Security Scanner &nbsp;|&nbsp;
  {total} findings across {scan_results.total_files} files &nbsp;|&nbsp;
  {now}
</footer>

<script>
// ── Confidence bar chart ──────────────────────────────────
const confData = [
  {{ score: 5, label: "5/5 Confirmed", color: "#ef4444", count: {conf_counts.get(5, 0)} }},
  {{ score: 4, label: "4/5 High",      color: "#f97316", count: {conf_counts.get(4, 0)} }},
  {{ score: 3, label: "3/5 Medium",    color: "#eab308", count: {conf_counts.get(3, 0)} }},
  {{ score: 2, label: "2/5 Low",       color: "#3b82f6", count: {conf_counts.get(2, 0)} }},
  {{ score: 1, label: "1/5 Very Low",  color: "#94a3b8", count: {conf_counts.get(1, 0)} }},
  {{ score: 0, label: "0/5 Info",      color: "#64748b", count: {conf_counts.get(0, 0)} }},
];
const maxConf = Math.max(...confData.map(d => d.count), 1);
const barsEl = document.getElementById("conf-bars");
confData.forEach(d => {{
  if (d.count === 0) return;
  const pct = Math.max(4, Math.round((d.count / maxConf) * 100));
  barsEl.innerHTML += `
    <div class="conf-bar-row">
      <span class="conf-bar-label" style="color:${{d.color}}">${{d.label}}</span>
      <div class="conf-bar-track">
        <div class="conf-bar-fill" style="width:${{pct}}%;background:${{d.color}}33;color:${{d.color}}">${{d.count}}</div>
      </div>
      <span class="conf-bar-count">${{d.count}}</span>
    </div>`;
}});

// ── Filtering ─────────────────────────────────────────────
const CRED_CATS = new Set([
  "Cloud Credentials","Auth Token","Payment Credentials",
  "Communication API","Database Credentials","Hardcoded Credentials",
  "Cryptographic Material","Package Registry"
]);

function applyFilters() {{
  const search = document.getElementById("search-input").value.toLowerCase();
  const confVal = document.getElementById("conf-filter").value;
  const catVal  = document.getElementById("cat-filter").value;
  const typeVal = document.getElementById("type-filter").value;
  const rows = document.querySelectorAll("#findings-body .finding-row");
  let visible = 0;
  rows.forEach(row => {{
    const text = row.textContent.toLowerCase();
    const conf = row.dataset.confidence;
    const cat  = row.dataset.category;
    const isCred = CRED_CATS.has(cat);
    const show =
      (!search || text.includes(search)) &&
      (!confVal || conf === confVal) &&
      (!catVal  || cat === catVal) &&
      (!typeVal || (typeVal === "cred" ? isCred : !isCred));
    row.classList.toggle("hidden", !show);
    if (show) visible++;
  }});
  document.getElementById("result-count").textContent = visible + " findings";
}}

document.getElementById("search-input").addEventListener("input", applyFilters);
document.getElementById("conf-filter").addEventListener("change", applyFilters);
document.getElementById("cat-filter").addEventListener("change", applyFilters);
document.getElementById("type-filter").addEventListener("change", applyFilters);

// ── Sorting ───────────────────────────────────────────────
let sortCol = -1, sortDir = 1;
function sortTable(col) {{
  const headers = document.querySelectorAll("thead th[data-col]");
  headers.forEach(h => h.classList.remove("sorted-asc", "sorted-desc"));
  if (sortCol === col) sortDir = -sortDir;
  else {{ sortCol = col; sortDir = 1; }}
  const th = document.querySelector(`thead th[data-col="${{col}}"]`);
  th.classList.add(sortDir === 1 ? "sorted-asc" : "sorted-desc");

  const tbody = document.getElementById("findings-body");
  const rows = Array.from(tbody.querySelectorAll(".finding-row"));
  rows.sort((a, b) => {{
    const aVal = a.cells[col]?.textContent.trim() || "";
    const bVal = b.cells[col]?.textContent.trim() || "";
    // Numeric sort for confidence column
    if (col === 0 || col === 5) {{
      return (parseFloat(bVal) - parseFloat(aVal)) * sortDir;
    }}
    return aVal.localeCompare(bVal) * sortDir;
  }});
  rows.forEach(r => tbody.appendChild(r));
}}
</script>
</body>
</html>"""

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write(html_content)

    return output_path
