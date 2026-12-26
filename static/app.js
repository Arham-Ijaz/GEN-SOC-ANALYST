const state = {
  threshold: 0.60,
  alerts: [],
  activeAlertId: null,
};

function showToast(msg, isError = false) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.style.borderColor = isError ? "#FF2A4B" : "#00F0FF";
  el.style.color = isError ? "#FF2A4B" : "#00F0FF";
  el.classList.remove("hidden");
  setTimeout(() => el.classList.add("hidden"), 3500);
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function bucketBadge(alert) {
  if (alert.manual_review) return `<span class="badge b-amber">MANUAL REVIEW</span>`;
  if (alert.predicted_grade === "TruePositive") return `<span class="badge b-red">CRITICAL THREAT</span>`;
  if (alert.predicted_grade === "BenignPositive") return `<span class="badge b-cyan">BENIGN ACTIVITY</span>`;
  return `<span class="badge b-green">FALSE ALARM</span>`;
}

function analystBadge(action) {
  if (action === "Confirmed Threat") return `<span class="badge b-red">CONFIRMED</span>`;
  if (action === "Dismissed") return `<span class="badge b-green">DISMISSED</span>`;
  return `<span style="color:#8B949E;font-size:0.75rem;">Pending</span>`;
}

function renderDonut(breakdown) {
  const box = document.getElementById("donutChart");
  const entries = [
    { label: "Critical Threats", val: breakdown["Critical Threats"] || 0, color: "#FF2A4B" },
    { label: "Manual Review", val: breakdown["Manual Review"] || 0, color: "#FFB800" },
    { label: "Benign Activity", val: breakdown["Benign Activity"] || 0, color: "#00F0FF" },
    { label: "False Alarms", val: breakdown["False Alarms"] || 0, color: "#00FF88" },
  ];
  const total = entries.reduce((s, e) => s + e.val, 0) || 1;
  let offset = 0;
  const r = 64;
  const circ = 2 * Math.PI * r;
  const arcs = entries.map((e) => {
    const dash = (e.val / total) * circ;
    const svgArc = `<circle cx="85" cy="85" r="${r}" fill="none" stroke="${e.color}" stroke-width="18"
      stroke-dasharray="${dash} ${circ - dash}" stroke-dashoffset="${-offset}" />`;
    offset += dash;
    return svgArc;
  }).join("");

  const legend = entries.map((e) => `
    <div style="display:flex;justify-content:space-between;align-items:center;font-size:0.78rem;margin-bottom:6px;">
      <span><span style="display:inline-block;width:9px;height:9px;border-radius:2px;background:${e.color};margin-right:7px;"></span>${e.label}</span>
      <span class="mono" style="color:${e.color};font-weight:700;">${e.val}</span>
    </div>
  `).join("");

  box.innerHTML = `
    <div style="display:flex;align-items:center;gap:20px;flex-wrap:wrap;justify-content:center;">
      <svg width="170" height="170" viewBox="0 0 170 170" style="transform:rotate(-90deg);">
        <circle cx="85" cy="85" r="${r}" fill="none" stroke="rgba(255,255,255,0.06)" stroke-width="18" />
        ${arcs}
        <text x="85" y="88" text-anchor="middle" fill="#E6EDF3" font-family="monospace" font-size="18" font-weight="700"
          transform="rotate(90 85 85)">${total}</text>
      </svg>
      <div style="min-width:155px;flex:1;">${legend}</div>
    </div>`;
}

function renderBarBins(bins) {
  const box = document.getElementById("riskChart");
  const keys = Object.keys(bins);
  const maxVal = Math.max(1, ...Object.values(bins));
  const colors = { "0-20": "#00FF88", "21-40": "#00F0FF", "41-60": "#FFB800", "61-80": "#FF7A00", "81-100": "#FF2A4B" };
  box.innerHTML = keys.map((k) => {
    const v = bins[k];
    const pct = Math.round((v / maxVal) * 100);
    return `
      <div style="margin-bottom:10px;">
        <div style="display:flex;justify-content:space-between;font-size:0.74rem;margin-bottom:3px;">
          <span class="mono" style="color:#8B949E;">Risk ${k}</span>
          <span class="mono" style="color:${colors[k]};font-weight:700;">${v}</span>
        </div>
        <div style="height:8px;background:#070A0F;border-radius:4px;overflow:hidden;">
          <div style="height:100%;width:${pct}%;background:${colors[k]};transition:width 0.4s ease;"></div>
        </div>
      </div>`;
  }).join("");
}

function renderTopDetectors(detectors) {
  const box = document.getElementById("detectorChart");
  if (!detectors.length) {
    box.innerHTML = `<div class="empty-msg">No detector telemetry yet.</div>`;
    return;
  }
  const maxCnt = Math.max(1, ...detectors.map((d) => d.count));
  box.innerHTML = detectors.map((d) => {
    const pct = Math.round((d.count / maxCnt) * 100);
    const col = d.critical_count > 0 ? "#FF2A4B" : "#00F0FF";
    return `
      <div style="margin-bottom:9px;">
        <div style="display:flex;justify-content:space-between;font-size:0.74rem;margin-bottom:3px;">
          <span class="mono">Detector #${escapeHtml(d.detector_id)}</span>
          <span class="mono" style="color:${col};">${d.count} alerts (${d.critical_count} crit)</span>
        </div>
        <div style="height:7px;background:#070A0F;border-radius:4px;overflow:hidden;">
          <div style="height:100%;width:${pct}%;background:${col};transition:width 0.4s ease;"></div>
        </div>
      </div>`;
  }).join("");
}

function renderAlertRows(tbody, alerts) {
  if (!alerts.length) {
    tbody.innerHTML = `<tr><td colspan="9" class="empty-msg">No alerts match the current filter.</td></tr>`;
    return;
  }
  tbody.innerHTML = alerts.map((a) => {
    const rowCls = a.manual_review ? "row-review" : (a.predicted_grade === "TruePositive" ? "row-critical" : "");
    return `
      <tr class="${rowCls}" data-id="${a.alert_db_id}">
        <td class="mono" style="color:#00F0FF;">${escapeHtml(a.alert_id)}</td>
        <td>${escapeHtml(a.category)}</td>
        <td>${escapeHtml(a.entity_type)}</td>
        <td class="mono">#${a.detector_id}</td>
        <td class="mono" style="font-weight:700;color:${a.risk_score >= 60 ? '#FF2A4B' : '#00F0FF'};">${a.risk_score.toFixed(1)}</td>
        <td class="mono">${(a.confidence * 100).toFixed(0)}%</td>
        <td>${bucketBadge(a)}</td>
        <td>${analystBadge(a.analyst_action)}</td>
      </tr>`;
  }).join("");
}

function renderFullQueueTable() {
  const q = document.getElementById("queueSearch").value.trim().toLowerCase();
  const bucket = document.getElementById("queueBucketFilter").value;
  const filtered = state.alerts.filter((a) => {
    if (bucket !== "All" && a.triage_bucket !== bucket) return false;
    if (q) {
      const hay = `${a.alert_id} ${a.category} ${a.detector_id} ${a.entity_type}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  document.getElementById("queueCountLabel").textContent = `${filtered.length} ALERTS`;
  const tbody = document.querySelector("#queueTable tbody");
  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="9" class="empty-msg">No alerts match the active filters.</td></tr>`;
    return;
  }
  tbody.innerHTML = filtered.map((a) => {
    const rowCls = a.manual_review ? "row-review" : (a.predicted_grade === "TruePositive" ? "row-critical" : "");
    return `
      <tr class="${rowCls}" data-id="${a.alert_db_id}">
        <td class="mono" style="color:#00F0FF;">${escapeHtml(a.alert_id)}</td>
        <td class="mono" style="font-size:0.74rem;color:#8B949E;">${escapeHtml(a.timestamp)}</td>
        <td>${escapeHtml(a.category)}</td>
        <td>${escapeHtml(a.entity_type)}</td>
        <td class="mono">#${a.detector_id}</td>
        <td class="mono" style="font-weight:700;color:${a.risk_score >= 60 ? '#FF2A4B' : '#00F0FF'};">${a.risk_score.toFixed(1)}</td>
        <td class="mono">${(a.confidence * 100).toFixed(0)}%</td>
        <td>${bucketBadge(a)}</td>
        <td>${analystBadge(a.analyst_action)}</td>
      </tr>`;
  }).join("");
}

async function loadDashboard() {
  const res = await fetch(`/api/dashboard?threshold=${state.threshold}`);
  const data = await res.json();
  state.alerts = data.alerts || [];

  document.getElementById("kpiTotal").textContent = data.kpis.total.toLocaleString();
  document.getElementById("kpiCritical").textContent = data.kpis.critical.toLocaleString();
  document.getElementById("kpiSafe").textContent = data.kpis.safe.toLocaleString();
  document.getElementById("kpiManual").textContent = data.kpis.manual_review.toLocaleString();
  document.getElementById("kpiThreshLabel").textContent = `${Math.round(state.threshold * 100)}%`;

  renderDonut(data.breakdown);
  renderBarBins(data.risk_bins);
  renderTopDetectors(data.top_detectors);

  renderAlertRows(document.querySelector("#warroomTable tbody"), state.alerts.slice(0, 15));
  renderFullQueueTable();
}

async function openExplainer(alertDbId) {
  state.activeAlertId = alertDbId;
  const res = await fetch(`/api/alert/${alertDbId}/explain?threshold=${state.threshold}`);
  if (!res.ok) return showToast("Failed to load alert details.", true);
  const d = await res.json();
  const exp = d.explanation;

  document.getElementById("drawerAlertId").textContent = `${d.alert_id} (Incident #${d.incident_id})`;
  document.getElementById("drawerMeta").textContent = `${d.category} · ${d.entity_type} (${d.evidence_role}) · Detector #${d.detector_id}`;

  const vEl = document.getElementById("drawerVerdict");
  const bar = document.getElementById("drawerConfBar");
  if (d.manual_review) {
    vEl.textContent = "SENT FOR MANUAL REVIEW";
    vEl.className = "verdict-banner b-amber";
    bar.style.background = "#FFB800";
  } else if (d.predicted_grade === "TruePositive") {
    vEl.textContent = "CRITICAL THREAT (TRUE POSITIVE)";
    vEl.className = "verdict-banner b-red";
    bar.style.background = "#FF2A4B";
  } else {
    vEl.textContent = `SAFE / ${d.predicted_grade.toUpperCase()}`;
    vEl.className = "verdict-banner b-green";
    bar.style.background = "#00FF88";
  }

  document.getElementById("drawerRisk").textContent = exp.risk_score.toFixed(1);
  document.getElementById("drawerConf").textContent = `${(d.confidence * 100).toFixed(0)}%`;
  bar.style.width = `${Math.round(d.confidence * 100)}%`;

  document.getElementById("drawerSummary").textContent = exp.summary;
  document.getElementById("drawerSignals").innerHTML = `
    <div class="sig-item"><div class="k">DETECTOR FREQUENCY</div><div class="v">${escapeHtml(exp.detector_frequency)}</div></div>
    <div class="sig-item"><div class="k">ALERT TITLE RARITY</div><div class="v">${escapeHtml(exp.title_rarity)}</div></div>
    <div class="sig-item"><div class="k">MITRE ATT&amp;CK</div><div class="v">${exp.mitre_present ? escapeHtml(exp.mitre_codes.join(", ") || "Present") : "None mapped"}</div></div>
    <div class="sig-item"><div class="k">LINKED ENTITIES</div><div class="v">${exp.active_signals.length ? escapeHtml(exp.active_signals.join(", ")) : "Minimal"}</div></div>
  `;

  document.getElementById("drawerChecklist").innerHTML = (d.checklist || [])
    .map((c) => `<li>${escapeHtml(c)}</li>`).join("");
  document.getElementById("drawerNotes").value = "";

  document.getElementById("drawerOverlay").classList.remove("hidden");
  document.getElementById("alertDrawer").classList.remove("hidden");
}

function closeDrawer() {
  document.getElementById("drawerOverlay").classList.add("hidden");
  document.getElementById("alertDrawer").classList.add("hidden");
}

async function submitFeedback(action) {
  if (!state.activeAlertId) return;
  const notes = document.getElementById("drawerNotes").value;
  const res = await fetch("/api/feedback", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ alert_db_id: state.activeAlertId, action, notes }),
  });
  if (res.ok) {
    showToast(`Saved "${action}" to soc_triage.db`);
    closeDrawer();
    await loadDashboard();
    await loadAuditLog();
  } else {
    showToast("Failed to save decision.", true);
  }
}

async function uploadCsvFile(file) {
  const fd = new FormData();
  fd.append("file", file);
  showToast(`Analyzing ${file.name}...`);
  const res = await fetch("/api/analyze-csv", { method: "POST", body: fd });
  const data = await res.json();
  if (!res.ok) return showToast(data.detail || "CSV validation failed.", true);
  showToast(data.message);
  await loadDashboard();
}

async function loadAuditLog() {
  const action = document.getElementById("auditFilter").value;
  const search = document.getElementById("auditSearch").value;
  const res = await fetch(`/api/audit-log?action=${encodeURIComponent(action)}&search=${encodeURIComponent(search)}`);
  const data = await res.json();
  const tbody = document.querySelector("#auditTable tbody");
  if (!data.records.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="empty-msg">No analyst decisions recorded yet. Click any alert row to confirm or dismiss it.</td></tr>`;
    return;
  }
  tbody.innerHTML = data.records.map((r) => `
    <tr>
      <td class="mono" style="font-size:0.74rem;color:#8B949E;">${escapeHtml(r.decided_at)}</td>
      <td class="mono" style="color:#00F0FF;">${escapeHtml(r.alert_id || `ALT-${r.alert_db_id}`)}</td>
      <td>${escapeHtml(r.category)}</td>
      <td class="mono">#${r.detector_id}</td>
      <td class="mono">${Number(r.risk_score).toFixed(1)}</td>
      <td class="mono">${Math.round(Number(r.confidence) * 100)}%</td>
      <td>${analystBadge(r.analyst_action)}</td>
      <td>${escapeHtml(r.notes || "-")}</td>
    </tr>
  `).join("");
}

// Event Wiring
document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    if (btn.dataset.tab === "audit") loadAuditLog();
  });
});

document.getElementById("goAnalyzerBtn").addEventListener("click", () => {
  document.querySelector('.tab-btn[data-tab="analyzer"]').click();
});

document.getElementById("thresholdSlider").addEventListener("input", (e) => {
  state.threshold = parseFloat(e.target.value);
  document.getElementById("thresholdVal").textContent = state.threshold.toFixed(2);
  loadDashboard();
});

document.getElementById("queueSearch").addEventListener("input", renderFullQueueTable);
document.getElementById("queueBucketFilter").addEventListener("change", renderFullQueueTable);
document.getElementById("auditSearch").addEventListener("input", loadAuditLog);
document.getElementById("auditFilter").addEventListener("change", loadAuditLog);

["#warroomTable tbody", "#queueTable tbody"].forEach((sel) => {
  document.querySelector(sel).addEventListener("click", (e) => {
    const tr = e.target.closest("tr[data-id]");
    if (tr) openExplainer(parseInt(tr.dataset.id, 10));
  });
});

document.getElementById("closeDrawerBtn").addEventListener("click", closeDrawer);
document.getElementById("drawerOverlay").addEventListener("click", closeDrawer);
document.getElementById("btnConfirmThreat").addEventListener("click", () => submitFeedback("Confirmed Threat"));
document.getElementById("btnDismissAlert").addEventListener("click", () => submitFeedback("Dismissed"));

const dropZone = document.getElementById("dropZone");
const csvInput = document.getElementById("csvFileInput");
document.getElementById("browseCsvBtn").addEventListener("click", () => csvInput.click());
csvInput.addEventListener("change", (e) => { if (e.target.files[0]) uploadCsvFile(e.target.files[0]); });
dropZone.addEventListener("dragover", (e) => { e.preventDefault(); dropZone.classList.add("dragover"); });
dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragover"));
dropZone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropZone.classList.remove("dragover");
  if (e.dataTransfer.files[0]) uploadCsvFile(e.dataTransfer.files[0]);
});

document.getElementById("loadSampleBtn").addEventListener("click", async () => {
  const res = await fetch("/api/load-sample", { method: "POST" });
  const data = await res.json();
  if (res.ok) { showToast(data.message); loadDashboard(); }
  else showToast(data.detail || "Error loading sample.", true);
});

document.getElementById("exportCsvBtn").addEventListener("click", () => {
  window.location.href = `/api/export-csv?threshold=${state.threshold}`;
});

document.getElementById("simForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const payload = {
    category: document.getElementById("simCategory").value,
    entity_type: document.getElementById("simEntity").value,
    evidence_role: document.getElementById("simRole").value,
    detector_id: parseInt(document.getElementById("simDetector").value, 10) || 0,
    alert_title: parseInt(document.getElementById("simTitle").value, 10) || 0,
    hour: parseInt(document.getElementById("simHour").value, 10) || 12,
    ip_address: parseInt(document.getElementById("simIp").value, 10) || 0,
    has_ip: document.getElementById("simHasIp").checked,
    has_mitre: document.getElementById("simHasMitre").checked,
    mitre_techniques: document.getElementById("simMitreText").value,
    threshold: state.threshold,
  };

  const res = await fetch("/api/simulate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const d = await res.json();
  document.getElementById("simEmpty").classList.add("hidden");
  document.getElementById("simOutput").classList.remove("hidden");

  const vEl = document.getElementById("simVerdictBadge");
  const bar = document.getElementById("simConfBar");
  if (d.manual_review) {
    vEl.textContent = "MANUAL REVIEW REQUIRED";
    vEl.className = "verdict-banner b-amber";
    bar.style.background = "#FFB800";
  } else if (d.predicted_grade === "TruePositive") {
    vEl.textContent = "CRITICAL THREAT (TRUE POSITIVE)";
    vEl.className = "verdict-banner b-red";
    bar.style.background = "#FF2A4B";
  } else {
    vEl.textContent = `SAFE / ${d.predicted_grade.toUpperCase()}`;
    vEl.className = "verdict-banner b-green";
    bar.style.background = "#00FF88";
  }

  document.getElementById("simRiskScore").textContent = d.risk_score.toFixed(1);
  document.getElementById("simConfidence").textContent = `${Math.round(d.confidence * 100)}%`;
  bar.style.width = `${Math.round(d.confidence * 100)}%`;
  document.getElementById("simSummary").textContent = d.explanation.summary;
  document.getElementById("simSignals").innerHTML = `
    <div class="sig-item"><div class="k">DETECTOR</div><div class="v">${escapeHtml(d.explanation.detector_frequency)}</div></div>
    <div class="sig-item"><div class="k">ALERT TITLE</div><div class="v">${escapeHtml(d.explanation.title_rarity)}</div></div>
  `;
});

// Initial load
loadDashboard();
loadAuditLog();
