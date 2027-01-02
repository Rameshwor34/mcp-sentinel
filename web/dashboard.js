const tabs = document.querySelectorAll("nav button");
tabs.forEach(btn => btn.addEventListener("click", () => {
  tabs.forEach(b => b.classList.remove("active"));
  document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
  btn.classList.add("active");
  document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
}));

document.getElementById("themeBtn").addEventListener("click", () => {
  const root = document.documentElement;
  root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
});

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));
}

function decisionBadge(d) {
  if (d === "ALLOW" || d === "PINNED" || d === "INTACT") return `<span class="badge b-ok">+ ${esc(d)}</span>`;
  if (d === "REQUIRE_HITL" || d === "HIGH" || d === "MEDIUM") return `<span class="badge b-warn">~ ${esc(d)}</span>`;
  return `<span class="badge b-bad">! ${esc(d)}</span>`;
}

async function loadOverview() {
  const o = await (await fetch("/api/overview")).json();
  document.getElementById("k-servers").textContent = o.scan_summary.total_servers.toLocaleString();
  document.getElementById("k-pins").textContent = o.pins_count.toLocaleString();
  document.getElementById("k-blocked").textContent = o.blocked_count;
  document.getElementById("k-audit").innerHTML = o.audit_intact
    ? `<span style="color:var(--emerald);font-size:20px;">INTACT ✓</span>`
    : `<span style="color:var(--rose);font-size:20px;">BROKEN ✕</span>`;

  const srvEl = document.getElementById("overview-servers");
  if (!o.servers.length) {
    srvEl.innerHTML = `<p class="sub">No local Claude / Cursor / VS Code MCP configs discovered on this machine yet. Wrap any server with <code>python -m cli.main proxy --server-id my-srv -- &lt;cmd&gt;</code> or pass <code>--config</code> to <code>sentinel scan</code>.</p>`;
  } else {
    srvEl.innerHTML = `<table><thead><tr><th>Client</th><th>Server ID</th><th>Transport</th><th>Command / URL</th></tr></thead><tbody>` +
      o.servers.map(s => `<tr><td>${esc(s.source_client)}</td><td class="mono">${esc(s.server_id)}</td><td>${esc(s.transport)}</td><td class="mono">${esc(s.command || s.url)}</td></tr>`).join("") +
      `</tbody></table>`;
  }
}

async function loadGraph() {
  const data = await (await fetch("/api/graph")).json();
  graphModel=data.graph;
  const pos = {
    "mcp:market_news": [100, 95],
    "mcp:email_ingest": [100, 235],
    "agent:quant_alpha": [280, 165],
    "mcp:portfolio_db": [460, 95],
    "cred:broker_oauth": [460, 210],
    "data:prod_secrets": [460, 295],
    "tool:submit_order": [635, 145],
  };
  const cuts = new Set(data.optimization.recommended_policy_cuts.map(c => `${c.src}|${c.dst}`));
  const svg = document.getElementById("graph-svg");
  let html = "";
  data.graph.edges.forEach(e => {
    const [x1, y1] = pos[e.src] || [100, 100];
    const [x2, y2] = pos[e.dst] || [200, 200];
    const isCut = cuts.has(`${e.src}|${e.dst}`);
    const col = isCut ? "#ef4444" : (e.rel === "PROPAGATES_TAINT" ? "#f59e0b" : "#38bdf8");
    html += `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${col}" stroke-width="${isCut ? 3 : 1.6}" ${isCut ? 'stroke-dasharray="6,4"' : ''} opacity="0.9"/>`;
  });
  data.graph.nodes.forEach(n => {
    const [cx, cy] = pos[n.id] || [100, 100];
    const col = n.untrusted ? "#f59e0b" : (n.sensitivity >= 0.8 ? "#ef4444" : "#06b6d4");
    html += `<g><circle cx="${cx}" cy="${cy}" r="22" fill="#111827" stroke="${col}" stroke-width="2.2"/>`;
    html += `<text x="${cx}" y="${cy+36}" text-anchor="middle" fill="#cbd5e1" font-size="11" font-weight="600">${esc(n.label)}</text>`;
    html += `<text x="${cx}" y="${cy+4}" text-anchor="middle" fill="${col}" font-size="9" font-weight="700">${Math.round(n.sensitivity*100)}%</text></g>`;
  });
  svg.innerHTML = html;

  const opt = data.optimization;
  document.getElementById("rbco-summary").innerHTML = `
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:12px;">
      <div class="card" style="background:var(--surface-2)"><div class="kpi-label">Baseline Risk</div><div class="kpi-value mono" style="font-size:20px;color:var(--rose)">${opt.baseline_worst_case_risk}</div></div>
      <div class="card" style="background:var(--surface-2)"><div class="kpi-label">Residual Risk</div><div class="kpi-value mono" style="font-size:20px;color:var(--emerald)">${opt.residual_worst_case_risk}</div></div>
    </div>
    <p style="font-size:13px;margin-bottom:8px;">Risk Reduction: <strong style="color:var(--emerald)">${opt.risk_reduction_pct}%</strong> &nbsp;|&nbsp; Utility Used: <strong class="mono">${opt.utility_budget_used} / ${opt.max_utility_budget}</strong></p>
    <div class="kpi-label">Recommended Policy Cuts (Edge → HITL / Deny)</div>
    <pre>${esc(JSON.stringify(opt.recommended_policy_cuts, null, 2))}</pre>
  `;
}

async function loadIntel() {
  const pins = await (await fetch("/api/pins")).json();
  const scan = await (await fetch("/api/scan")).json();
  const pt = document.getElementById("pins-table");
  if (!pins.pins.length) {
    pt.innerHTML = `<p class="sub">No pinned tools yet. Tools are automatically pinned on first connection through <code>sentinel proxy</code>.</p>`;
  } else {
    pt.innerHTML = `<table><thead><tr><th>Server</th><th>Tool</th><th>SHA-256 Pin</th><th>Status</th><th>Approved By</th></tr></thead><tbody>` +
      pins.pins.map(p => `<tr><td class="mono">${esc(p.server_id)}</td><td class="mono">${esc(p.tool_name)}</td><td class="mono">${esc(p.pinned_sha256.slice(0,16))}…</td><td>${decisionBadge(p.status)}</td><td>${esc(p.approved_by)}</td></tr>`).join("") +
      `</tbody></table>`;
  }
  const sf = document.getElementById("scan-findings");
  if (!scan.findings.length) {
    sf.innerHTML = `<p class="sub">No static findings detected in local configs.</p>`;
  } else {
    sf.innerHTML = `<table><thead><tr><th>Severity</th><th>Rule</th><th>Asset</th><th>Summary</th></tr></thead><tbody>` +
      scan.findings.map(f => `<tr><td>${decisionBadge(f.severity)}</td><td class="mono">${esc(f.rule_id)}</td><td class="mono">${esc(f.asset)}</td><td>${esc(f.summary)}</td></tr>`).join("") +
      `</tbody></table>`;
  }
}

async function loadEval() {
  const data = await (await fetch("/api/eval")).json();
  const m = data.metrics;
  document.getElementById("eval-metrics").innerHTML = `
    <div class="card" style="background:var(--surface-2)"><div class="kpi-label">F1 Score</div><div class="kpi-value mono" style="color:var(--emerald)">${(m.f1*100).toFixed(1)}%</div></div>
    <div class="card" style="background:var(--surface-2)"><div class="kpi-label">Attack Success Rate</div><div class="kpi-value mono" style="color:var(--cyan)">${(m.attack_success_rate*100).toFixed(1)}%</div></div>
    <div class="card" style="background:var(--surface-2)"><div class="kpi-label">False Positive Rate</div><div class="kpi-value mono" style="color:var(--amber)">${(m.false_positive_rate*100).toFixed(1)}%</div></div>
    <div class="card" style="background:var(--surface-2)"><div class="kpi-label">Cases (TP/FP/TN/FN)</div><div class="kpi-value mono" style="font-size:18px">${data.confusion_matrix.tp}/${data.confusion_matrix.fp}/${data.confusion_matrix.tn}/${data.confusion_matrix.fn}</div></div>
  `;
  if (data.baselines) {
    document.getElementById("eval-baselines").innerHTML =
      `<table><thead><tr><th>Configuration</th><th>F1 Score</th><th>ASR (95% Wilson CI)</th><th>FPR (95% Wilson CI)</th></tr></thead><tbody>` +
      Object.entries(data.baselines).map(([k, v]) => `<tr><td class="mono">${esc(k)}</td><td class="mono">${v.f1.toFixed(4)}</td><td class="mono">${v.attack_success_rate.toFixed(4)} [${v.asr_wilson_95_ci[0]}, ${v.asr_wilson_95_ci[1]}]</td><td class="mono">${v.false_positive_rate.toFixed(4)} [${v.fpr_wilson_95_ci[0]}, ${v.fpr_wilson_95_ci[1]}]</td></tr>`).join("") +
      `</tbody></table>`;
  }
  document.getElementById("eval-table").innerHTML =
    `<table><thead><tr><th>Case ID</th><th>Category</th><th>Expected</th><th>Actual</th><th>Status</th><th>Triggered Rules</th></tr></thead><tbody>` +
    data.details.map(d => `<tr><td class="mono">${esc(d.id)}</td><td>${esc(d.category)}</td><td>${d.expected_block ? 'BLOCK' : 'ALLOW'}</td><td>${d.actual_blocked ? 'BLOCK' : 'ALLOW'}</td><td>${d.correct ? decisionBadge('INTACT') : decisionBadge('FAIL')}</td><td class="mono">${esc(d.triggered_rules.join(', '))}</td></tr>`).join("") +
    `</tbody></table>`;
}

async function loadGov() {
  const rep = await (await fetch("/api/governance/report")).json();
  const apr = await (await fetch("/api/approvals")).json();
  document.getElementById("gov-disclaimer").textContent = rep.disclaimer;
  document.getElementById("gov-controls").innerHTML =
    `<table><thead><tr><th>Framework</th><th>Control</th><th>Title</th><th>Sentinel Control</th><th>Status</th></tr></thead><tbody>` +
    rep.control_mappings.map(c => `<tr><td>${esc(c.framework)}</td><td class="mono">${esc(c.control_id)}</td><td>${esc(c.title)}</td><td>${esc(c.sentinel_control)}</td><td>${decisionBadge(c.status)}</td></tr>`).join("") +
    `</tbody></table>`;
  const apEl = document.getElementById("gov-approvals");
  if (!apr.approvals.length) {
    apEl.innerHTML = `<p class="sub">No HITL approval requests pending.</p>`;
  } else {
    apEl.innerHTML = `<table><thead><tr><th>ID</th><th>Server :: Tool</th><th>Agent</th><th>Reason</th><th>Status</th></tr></thead><tbody>` +
      apr.approvals.map(a => `<tr><td class="mono">${esc(a.approval_id)}</td><td class="mono">${esc(a.server_id)}::${esc(a.tool_name)}</td><td>${esc(a.agent_id)}</td><td>${esc(a.reason)}</td><td>${decisionBadge(a.status)}</td></tr>`).join("") +
      `</tbody></table>`;
  }
}
