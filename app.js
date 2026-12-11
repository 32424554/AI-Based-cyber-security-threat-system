import {
  loadState,
  resetState,
  clearLogs,
  getStorageSizeKB,
  addThreat,
  updateThreatStatus,
  addLoginSession,
  addReport,
  saveSettings
} from './storage.js';
import {
  analyzePayloadAndBehavior,
  generateSimulatedAttack,
  generateSimulatedLogin,
  generateRandomTelemetry
} from './engine.js';
import { renderTimelineChart, renderVectorChart } from './charts.js';

let state = loadState();
let streamActive = true;
let streamTimer = null;
let lastInspectorResult = null;
let activeReport = null;

const VIEW_META = {
  overview: ['Security Overview', 'Real-time AI behavioral monitoring & local telemetry'],
  logins: ['Unusual Login Patterns', 'Geo-velocity, off-hours access & brute-force detection'],
  threats: ['Threat & Attack Feed', 'Live payload inspection, triage & automated mitigation'],
  inspector: ['AI Heuristic Inspector', 'Test raw HTTP payloads and session metadata'],
  reports: ['Security Reports', 'Compile executive & technical snapshots from localStorage'],
  settings: ['Engine & Storage', 'Tune detection thresholds and manage local persistence']
};

function escapeHtml(val) {
  return String(val ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function formatTime(iso) {
  const d = new Date(iso);
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function severityBadge(sev) {
  const key = String(sev).toLowerCase();
  return `<span class="badge ${key}">${escapeHtml(sev)}</span>`;
}

function statusBadge(status) {
  const map = {
    Open: 'critical',
    Investigating: 'medium',
    Mitigated: 'good',
    'False Positive': 'neutral',
    Blocked: 'critical',
    'MFA Challenge': 'medium',
    Allowed: 'good'
  };
  const cls = map[status] || 'neutral';
  return `<span class="badge ${cls}">${escapeHtml(status)}</span>`;
}

function showToast(message) {
  const container = document.getElementById('toast-container');
  const el = document.createElement('div');
  el.className = 'toast';
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => el.remove(), 3400);
}

function switchView(viewName) {
  document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach((n) => n.classList.remove('active'));

  const targetView = document.getElementById(`view-${viewName}`);
  const targetNav = document.querySelector(`.nav-item[data-view="${viewName}"]`);
  if (targetView) targetView.classList.add('active');
  if (targetNav) targetNav.classList.add('active');

  const meta = VIEW_META[viewName] || VIEW_META.overview;
  document.getElementById('page-title').textContent = meta[0];
  document.getElementById('page-subtitle').textContent = meta[1];
  document.getElementById('sidebar').classList.remove('open');

  if (viewName === 'overview') {
    renderCharts();
  }
}

function renderKPIs() {
  const openThreats = state.threats.filter((t) => t.status === 'Open' || t.status === 'Investigating');
  const criticalCount = openThreats.filter((t) => t.severity === 'Critical').length;
  const mitigatedCount = state.threats.filter((t) => t.status === 'Mitigated').length;
  const anomalies = state.logins.filter((l) => l.riskScore >= 50);

  const avgConfidence = state.threats.length
    ? Math.round(state.threats.reduce((s, t) => s + t.confidence, 0) / state.threats.length)
    : 0;

  const penalty = openThreats.reduce((acc, t) => {
    if (t.severity === 'Critical') return acc + 10;
    if (t.severity === 'High') return acc + 6;
    if (t.severity === 'Medium') return acc + 3;
    return acc + 1;
  }, 0);
  const posture = Math.max(18, Math.min(100, 100 - penalty));

  document.getElementById('kpi-posture').innerHTML = `${posture}<span class="kpi-unit">/100</span>`;
  const postureTag = document.getElementById('kpi-posture-tag');
  postureTag.textContent = posture >= 80 ? 'Protected' : posture >= 55 ? 'Elevated' : 'At Risk';
  postureTag.className = `kpi-tag ${posture >= 80 ? 'good' : posture >= 55 ? 'warn' : 'danger'}`;

  document.getElementById('kpi-open-threats').textContent = String(openThreats.length);
  document.getElementById('kpi-critical-count').textContent = `${criticalCount} critical severity`;
  document.getElementById('kpi-anomalies').textContent = String(anomalies.length);
  const rate = state.logins.length ? Math.round((anomalies.length / state.logins.length) * 100) : 0;
  document.getElementById('kpi-anomaly-rate').textContent = `${rate}% of total sessions`;
  document.getElementById('kpi-mitigated').textContent = String(mitigatedCount);
  document.getElementById('kpi-avg-confidence').textContent = `Avg AI confidence: ${avgConfidence}%`;

  document.getElementById('badge-threats').textContent = String(openThreats.length);
  document.getElementById('badge-logins').textContent = String(anomalies.length);
  document.getElementById('storage-usage').textContent = `${getStorageSizeKB()} KB stored`;
}

function renderOverviewAlerts() {
  const tbody = document.getElementById('overview-alerts-body');
  const priority = [...state.threats]
    .sort((a, b) => b.riskScore - a.riskScore)
    .slice(0, 6);

  if (priority.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" class="muted-text">No alerts recorded in localStorage.</td></tr>';
    return;
  }

  tbody.innerHTML = priority
    .map(
      (t) => `
      <tr>
        <td class="mono">${formatTime(t.timestamp)}</td>
        <td><strong>${escapeHtml(t.classification)}</strong></td>
        <td class="mono">${escapeHtml(t.sourceIp)}</td>
        <td class="mono">${escapeHtml(t.endpoint)}</td>
        <td class="mono">${t.riskScore}/100</td>
        <td>${statusBadge(t.status)}</td>
        <td><button class="btn btn-secondary btn-xs" data-inspect="${t.id}">Inspect</button></td>
      </tr>
    `
    )
    .join('');
}

function renderCharts() {
  renderTimelineChart(document.getElementById('timeline-chart'), state.hourly);
  renderVectorChart(
    document.getElementById('vector-chart'),
    state.threats,
    document.getElementById('vector-legend')
  );
}

function renderLoginsView() {
  const total = state.logins.length;
  const flagged = state.logins.filter((l) => l.riskScore >= 50).length;
  const blocked = state.logins.filter((l) => l.riskScore >= 75).length;

  document.getElementById('login-total').textContent = String(total);
  document.getElementById('login-flagged').textContent = String(flagged);
  document.getElementById('login-blocked').textContent = String(blocked);

  const tbody = document.getElementById('logins-table-body');
  if (total === 0) {
    tbody.innerHTML = '<tr><td colspan="7" class="muted-text">No login sessions stored.</td></tr>';
    return;
  }

  tbody.innerHTML = state.logins
    .map(
      (l) => `
      <tr>
        <td class="mono">${formatTime(l.timestamp)}</td>
        <td class="mono">${escapeHtml(l.user)}</td>
        <td><div>${escapeHtml(l.location)}</div><div class="mono muted-text">${escapeHtml(l.ip)}</div></td>
        <td>${escapeHtml(l.device)}</td>
        <td>${l.signals.map((s) => `<span class="badge neutral">${escapeHtml(s)}</span>`).join(' ')}</td>
        <td class="mono"><strong>${l.riskScore}</strong>/100</td>
        <td>${statusBadge(l.decision)}</td>
      </tr>
    `
    )
    .join('');
}

function renderThreatsView() {
  const query = document.getElementById('threat-search').value.trim().toLowerCase();
  const sevFilter = document.getElementById('threat-severity-filter').value;
  const statusFilter = document.getElementById('threat-status-filter').value;

  const filtered = state.threats.filter((t) => {
    if (sevFilter !== 'all' && t.severity !== sevFilter) return false;
    if (statusFilter !== 'all' && t.status !== statusFilter) return false;
    if (query) {
      const hay = `${t.sourceIp} ${t.classification} ${t.endpoint} ${t.payload}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  const tbody = document.getElementById('threats-table-body');
  if (filtered.length === 0) {
    tbody.innerHTML = '<tr><td colspan="8" class="muted-text">No matching threats found.</td></tr>';
    return;
  }

  tbody.innerHTML = filtered
    .map(
      (t) => `
      <tr>
        <td class="mono">${formatTime(t.timestamp)}</td>
        <td>${severityBadge(t.severity)}</td>
        <td><strong>${escapeHtml(t.classification)}</strong></td>
        <td class="mono">${escapeHtml(t.sourceIp)}</td>
        <td class="mono">${escapeHtml(t.endpoint)}</td>
        <td class="mono">${t.confidence}%</td>
        <td>${statusBadge(t.status)}</td>
        <td>
          <div class="filter-bar">
            <button class="btn btn-secondary btn-xs" data-inspect="${t.id}">Inspect</button>
            ${
              t.status !== 'Mitigated'
                ? `<button class="btn btn-primary btn-xs" data-mitigate="${t.id}">Mitigate</button>`
                : ''
            }
          </div>
        </td>
      </tr>
    `
    )
    .join('');
}

function openThreatModal(id) {
  const item = state.threats.find((t) => t.id === id);
  if (!item) return;

  document.getElementById('modal-title').textContent = `${item.classification} (${item.id})`;
  document.getElementById('modal-body').innerHTML = `
    <div class="form-row">
      <div><strong>Severity:</strong> ${severityBadge(item.severity)}</div>
      <div><strong>Status:</strong> ${statusBadge(item.status)}</div>
    </div>
    <div class="form-row">
      <div><strong>Source IP:</strong> <span class="mono">${escapeHtml(item.sourceIp)}</span></div>
      <div><strong>AI Risk Score:</strong> <span class="mono">${item.riskScore}/100 (${item.confidence}% conf.)</span></div>
    </div>
    <div><strong>Endpoint:</strong> <span class="mono">${escapeHtml(item.endpoint)}</span></div>
    <div><strong>User-Agent:</strong> <span class="mono">${escapeHtml(item.userAgent)}</span></div>
    <div>
      <strong>Captured Payload:</strong>
      <div class="code-block">${escapeHtml(item.payload)}</div>
    </div>
    <div>
      <strong>AI Signals:</strong>
      <div class="signal-list" style="margin-top:6px;">
        ${item.signals.map((s) => `<div class="signal-item"><span>${escapeHtml(s)}</span></div>`).join('')}
      </div>
    </div>
    <div class="remediation-box">
      <strong>Recommended Remediation:</strong> ${escapeHtml(item.recommendation)}
    </div>
  `;

  document.getElementById('modal-foot').innerHTML = `
    <button class="btn btn-secondary" data-triage="${item.id}" data-status="Investigating">Mark Investigating</button>
    <button class="btn btn-secondary" data-triage="${item.id}" data-status="False Positive">False Positive</button>
    <button class="btn btn-primary" data-triage="${item.id}" data-status="Mitigated">Mitigate &amp; Block</button>
  `;

  document.getElementById('event-modal').classList.add('open');
}

function closeModal() {
  document.getElementById('event-modal').classList.remove('open');
}

function buildReportData(title, scope) {
  const threats =
    scope === 'critical_high'
      ? state.threats.filter((t) => t.severity === 'Critical' || t.severity === 'High')
      : scope === 'logins'
      ? []
      : state.threats;

  const anomalies = state.logins.filter((l) => l.riskScore >= 50);

  return {
    id: `rep-${Date.now().toString().slice(-6)}`,
    title,
    scope,
    generatedAt: new Date().toISOString(),
    summary: {
      totalThreats: threats.length,
      openThreats: threats.filter((t) => t.status === 'Open' || t.status === 'Investigating').length,
      mitigatedThreats: threats.filter((t) => t.status === 'Mitigated').length,
      loginAnomalies: anomalies.length
    },
    threats: threats.slice(0, 25),
    anomalies: anomalies.slice(0, 25)
  };
}

function renderReportPreview(report) {
  activeReport = report;
  const el = document.getElementById('report-preview');
  if (!report) {
    el.innerHTML = '<div class="muted-text">Generate a report to preview executive metrics and incident logs.</div>';
    return;
  }

  el.innerHTML = `
    <div>
      <h3>${escapeHtml(report.title)}</h3>
      <div class="muted-text">Generated ${new Date(report.generatedAt).toLocaleString()} &bull; Scope: ${escapeHtml(report.scope)}</div>
    </div>
    <div class="report-summary-grid">
      <div class="report-stat">
        <div class="report-stat-label">Threats Included</div>
        <div class="report-stat-val">${report.summary.totalThreats}</div>
      </div>
      <div class="report-stat">
        <div class="report-stat-label">Open / Active</div>
        <div class="report-stat-val text-rose">${report.summary.openThreats}</div>
      </div>
      <div class="report-stat">
        <div class="report-stat-label">Mitigated</div>
        <div class="report-stat-val text-good">${report.summary.mitigatedThreats}</div>
      </div>
      <div class="report-stat">
        <div class="report-stat-label">Login Anomalies</div>
        <div class="report-stat-val text-amber">${report.summary.loginAnomalies}</div>
      </div>
    </div>
    <div>
      <div class="report-section-title">Top Threat Findings</div>
      ${
        report.threats.length === 0
          ? '<div class="muted-text">No threat events in selected scope.</div>'
          : `<table class="data-table">
              <thead><tr><th>Severity</th><th>Classification</th><th>Source IP</th><th>Risk</th><th>Status</th></tr></thead>
              <tbody>
                ${report.threats
                  .slice(0, 8)
                  .map(
                    (t) => `
                  <tr>
                    <td>${severityBadge(t.severity)}</td>
                    <td>${escapeHtml(t.classification)}</td>
                    <td class="mono">${escapeHtml(t.sourceIp)}</td>
                    <td class="mono">${t.riskScore}/100</td>
                    <td>${statusBadge(t.status)}</td>
                  </tr>
                `
                  )
                  .join('')}
              </tbody>
            </table>`
      }
    </div>
    <div>
      <div class="report-section-title">Unusual Login Activity</div>
      ${
        report.anomalies.length === 0
          ? '<div class="muted-text">No anomalous logins recorded.</div>'
          : `<table class="data-table">
              <thead><tr><th>User</th><th>Location / IP</th><th>Risk</th><th>Decision</th></tr></thead>
              <tbody>
                ${report.anomalies
                  .slice(0, 6)
                  .map(
                    (l) => `
                  <tr>
                    <td class="mono">${escapeHtml(l.user)}</td>
                    <td>${escapeHtml(l.location)} (${escapeHtml(l.ip)})</td>
                    <td class="mono">${l.riskScore}/100</td>
                    <td>${statusBadge(l.decision)}</td>
                  </tr>
                `
                  )
                  .join('')}
              </tbody>
            </table>`
      }
    </div>
  `;
}

function renderReportHistory() {
  const list = document.getElementById('report-history-list');
  if (state.reports.length === 0) {
    list.innerHTML = '<div class="muted-text">No saved snapshots yet.</div>';
    return;
  }

  list.innerHTML = state.reports
    .map(
      (r) => `
      <div class="history-item" data-load-report="${r.id}">
        <div>
          <div><strong>${escapeHtml(r.title)}</strong></div>
          <div class="muted-text">${new Date(r.generatedAt).toLocaleString()}</div>
        </div>
        <span class="badge neutral">${r.summary.totalThreats} events</span>
      </div>
    `
    )
    .join('');
}

function syncSettingsForm() {
  document.getElementById('set-bf-threshold').value = state.settings.bruteForceThreshold;
  document.getElementById('set-mitigate-score').value = state.settings.autoMitigateScore;
  document.getElementById('set-auto-mitigate').checked = state.settings.autoMitigate;
}

function renderAll() {
  renderKPIs();
  renderOverviewAlerts();
  renderCharts();
  renderLoginsView();
  renderThreatsView();
  renderReportHistory();
  if (!activeReport) {
    renderReportPreview(state.reports[0] || buildReportData('Live Security Posture Snapshot', 'all'));
  }
  syncSettingsForm();
}

function downloadFile(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function startStream() {
  if (streamTimer) clearInterval(streamTimer);
  streamTimer = setInterval(() => {
    if (!streamActive) return;
    const event = generateRandomTelemetry(state.settings);
    if (event.type === 'threat') {
      state = addThreat(state, event.item);
    } else {
      state = addLoginSession(state, event.item);
    }
    renderKPIs();
    renderOverviewAlerts();
    renderLoginsView();
    renderThreatsView();
    if (document.getElementById('view-overview').classList.contains('active')) {
      renderCharts();
    }
  }, 6000);
}

function bindEvents() {
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });

  document.querySelectorAll('[data-jump]').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.jump));
  });

  document.getElementById('menu-toggle').addEventListener('click', () => {
    document.getElementById('sidebar').classList.toggle('open');
  });

  document.getElementById('toggle-stream-btn').addEventListener('click', (e) => {
    streamActive = !streamActive;
    e.target.textContent = streamActive ? 'Pause Stream' : 'Resume Stream';
    const pill = document.getElementById('live-status-pill');
    pill.classList.toggle('paused', !streamActive);
    pill.querySelector('span:last-child').textContent = streamActive ? 'Live Telemetry' : 'Stream Paused';
  });

  document.getElementById('quick-report-btn').addEventListener('click', () => {
    const rep = buildReportData('Executive Security Snapshot', 'all');
    state = addReport(state, rep);
    renderKPIs();
    renderReportHistory();
    renderReportPreview(rep);
    switchView('reports');
    showToast('Security report generated and saved to localStorage.');
  });

  document.querySelectorAll('[data-sim-attack]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const threat = generateSimulatedAttack(btn.dataset.simAttack, state.settings);
      state = addThreat(state, threat);
      renderAll();
      showToast(`Detected ${threat.classification} (${threat.severity})`);
    });
  });

  document.querySelectorAll('[data-sim-login]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const session = generateSimulatedLogin(btn.dataset.simLogin, state.settings);
      state = addLoginSession(state, session);
      renderAll();
      showToast(`Login session logged: ${session.decision}`);
    });
  });

  ['threat-search', 'threat-severity-filter', 'threat-status-filter'].forEach((id) => {
    document.getElementById(id).addEventListener('input', renderThreatsView);
    document.getElementById(id).addEventListener('change', renderThreatsView);
  });

  document.addEventListener('click', (e) => {
    const inspectBtn = e.target.closest('[data-inspect]');
    if (inspectBtn) {
      openThreatModal(inspectBtn.dataset.inspect);
      return;
    }

    const mitigateBtn = e.target.closest('[data-mitigate]');
    if (mitigateBtn) {
      state = updateThreatStatus(state, mitigateBtn.dataset.mitigate, 'Mitigated');
      renderAll();
      showToast('Threat mitigated and saved.');
      return;
    }

    const triageBtn = e.target.closest('[data-triage]');
    if (triageBtn) {
      state = updateThreatStatus(state, triageBtn.dataset.triage, triageBtn.dataset.status);
      closeModal();
      renderAll();
      showToast(`Status updated to ${triageBtn.dataset.status}.`);
      return;
    }

    const loadRep = e.target.closest('[data-load-report]');
    if (loadRep) {
      const found = state.reports.find((r) => r.id === loadRep.dataset.loadReport);
      if (found) renderReportPreview(found);
    }
  });

  document.getElementById('modal-close').addEventListener('click', closeModal);
  document.getElementById('event-modal').addEventListener('click', (e) => {
    if (e.target.id === 'event-modal') closeModal();
  });

  document.getElementById('inspector-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const input = {
      ip: document.getElementById('insp-ip').value,
      endpoint: document.getElementById('insp-endpoint').value,
      attempts: Number(document.getElementById('insp-attempts').value),
      distanceKm: Number(document.getElementById('insp-distance').value),
      userAgent: document.getElementById('insp-ua').value,
      payload: document.getElementById('insp-payload').value
    };
    const result = analyzePayloadAndBehavior(input, state.settings);
    lastInspectorResult = { input, result };
    document.getElementById('insp-log-btn').disabled = false;

    document.getElementById('inspector-output').className = 'verdict-card';
    document.getElementById('inspector-output').innerHTML = `
      <div class="verdict-top">
        <div>
          <div class="muted-text">Classification</div>
          <strong>${escapeHtml(result.classification)}</strong>
          <div style="margin-top:6px;">${severityBadge(result.severity)}</div>
        </div>
        <div style="text-align:right;">
          <div class="muted-text">AI Risk Score</div>
          <div class="verdict-score">${result.riskScore}<span class="kpi-unit">/100</span></div>
          <div class="muted-text">${result.confidence}% confidence</div>
        </div>
      </div>
      <div>
        <div class="subhead" style="margin-bottom:6px;">Matched Heuristic Signals</div>
        <div class="signal-list">
          ${result.signals.map((s) => `<div class="signal-item"><span>${escapeHtml(s)}</span></div>`).join('')}
        </div>
      </div>
      <div class="remediation-box">
        <strong>Remediation:</strong> ${escapeHtml(result.recommendation)}
      </div>
    `;
  });

  document.getElementById('insp-log-btn').addEventListener('click', () => {
    if (!lastInspectorResult) return;
    const { input, result } = lastInspectorResult;
    const threat = {
      id: `thr-${Date.now().toString().slice(-6)}`,
      timestamp: new Date().toISOString(),
      severity: result.severity,
      classification: result.classification,
      sourceIp: input.ip,
      endpoint: input.endpoint,
      payload: input.payload,
      userAgent: input.userAgent,
      riskScore: result.riskScore,
      confidence: result.confidence,
      status: state.settings.autoMitigate && result.riskScore >= state.settings.autoMitigateScore ? 'Mitigated' : 'Open',
      signals: result.signals,
      recommendation: result.recommendation
    };
    state = addThreat(state, threat);
    renderAll();
    showToast('Inspected event logged to Threat Feed.');
  });

  document.getElementById('report-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const title = document.getElementById('report-title-input').value.trim() || 'Security Report';
    const scope = document.getElementById('report-scope-input').value;
    const rep = buildReportData(title, scope);
    state = addReport(state, rep);
    renderKPIs();
    renderReportHistory();
    renderReportPreview(rep);
    showToast('Report snapshot saved to localStorage.');
  });

  document.getElementById('export-json-btn').addEventListener('click', () => {
    if (!activeReport) return;
    downloadFile(`${activeReport.id}.json`, JSON.stringify(activeReport, null, 2), 'application/json');
  });

  document.getElementById('export-csv-btn').addEventListener('click', () => {
    if (!activeReport) return;
    const rows = [
      ['ID', 'Timestamp', 'Severity', 'Classification', 'SourceIP', 'Endpoint', 'RiskScore', 'Status'],
      ...activeReport.threats.map((t) => [
        t.id,
        t.timestamp,
        t.severity,
        `"${t.classification.replaceAll('"', '""')}"`,
        t.sourceIp,
        t.endpoint,
        t.riskScore,
        t.status
      ])
    ];
    const csv = rows.map((r) => r.join(',')).join('\n');
    downloadFile(`${activeReport.id}.csv`, csv, 'text/csv');
  });

  document.getElementById('print-report-btn').addEventListener('click', () => {
    window.print();
  });

  document.getElementById('settings-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const nextSettings = {
      bruteForceThreshold: Number(document.getElementById('set-bf-threshold').value) || 5,
      autoMitigateScore: Number(document.getElementById('set-mitigate-score').value) || 85,
      autoMitigate: document.getElementById('set-auto-mitigate').checked
    };
    state = saveSettings(state, nextSettings);
    renderKPIs();
    showToast('Detection rules saved to localStorage.');
  });

  document.getElementById('backup-db-btn').addEventListener('click', () => {
    downloadFile('aegissoc-backup.json', JSON.stringify(state, null, 2), 'application/json');
  });

  document.getElementById('reset-demo-btn').addEventListener('click', () => {
    state = resetState();
    activeReport = null;
    renderAll();
    showToast('Baseline telemetry restored.');
  });

  document.getElementById('clear-db-btn').addEventListener('click', () => {
    state = clearLogs(state);
    activeReport = null;
    renderAll();
    showToast('All telemetry logs cleared.');
  });

  window.addEventListener('resize', () => {
    if (document.getElementById('view-overview').classList.contains('active')) {
      renderCharts();
    }
  });
}

bindEvents();
renderAll();
startStream();
