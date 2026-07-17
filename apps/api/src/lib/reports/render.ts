import type { SocSummaryReport } from './soc-summary.js';
import type { IncidentReport } from './incident-report.js';

function escapeHtml(value: string): string {
  return value.replace(/[&<>'"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' })[c] ?? c);
}

function rankedTable(title: string, items: Array<{ name: string; count: number }>): string {
  if (!items.length) return `<h2>${title}</h2><p class="muted">No data available.</p>`;
  const rows = items.map((item) => `<tr><td>${escapeHtml(item.name)}</td><td>${item.count}</td></tr>`).join('');
  return `<h2>${title}</h2><table><tbody>${rows}</tbody></table>`;
}

export function renderSocSummaryHtml(report: SocSummaryReport): string {
  return `<!doctype html><html><head><meta charset="utf-8"><title>SOC Summary Report</title>
<style>body{font-family:Arial,sans-serif;max-width:900px;margin:40px auto;color:#172033}
h1{color:#0b5cff}.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}
.card{border:1px solid #dce3ee;border-radius:12px;padding:16px}.card strong{font-size:32px;display:block}
table{width:100%;border-collapse:collapse;margin:12px 0 24px}
th,td{border-bottom:1px solid #e4e8ef;padding:10px;text-align:left}
.meta{color:#64748b}.critical{color:#b91c1c}</style></head><body>
<p class="meta">Generated ${new Date(report.generatedAt).toLocaleString()} — window: ${report.windowHours}h (${new Date(report.from).toLocaleString()} to ${new Date(report.to).toLocaleString()})</p>
<h1>SOC Summary Report</h1>
<p>${escapeHtml(report.executiveSummary)}</p>
<div class="grid">
<div class="card"><span>Events</span><strong>${report.totalEvents}</strong></div>
<div class="card"><span>Alerts</span><strong>${report.totalAlerts}</strong></div>
<div class="card"><span>Critical (open)</span><strong class="critical">${report.criticalAlerts}</strong></div>
</div>
${rankedTable('Top source IPs', report.topSourceIps)}
${rankedTable('Top users', report.topUsers)}
${rankedTable('Top hosts', report.topHosts)}
${rankedTable('Top detection rules', report.topRules)}
${rankedTable('MITRE ATT&CK tactics observed', report.mitreTactics)}
<h2>Source health</h2>
<table><tbody>${report.sourceHealth.map((s) => `<tr><td>${escapeHtml(s.name)}</td><td>${s.silent ? 'SILENT' : 'active'}</td></tr>`).join('')}</tbody></table>
<h2>Recommended actions</h2>
<ol>${report.recommendations.map((r) => `<li>${escapeHtml(r)}</li>`).join('')}</ol>
</body></html>`;
}

export function renderSocSummaryCsv(report: SocSummaryReport): string {
  const lines = [
    'metric,value',
    `total_events,${report.totalEvents}`,
    `total_alerts,${report.totalAlerts}`,
    `open_alerts,${report.openAlerts}`,
    `critical_alerts,${report.criticalAlerts}`,
    `open_incidents,${report.openIncidents}`,
    '',
    'top_source_ips,count',
    ...report.topSourceIps.map((r) => `${r.name},${r.count}`),
    '',
    'top_rules,count',
    ...report.topRules.map((r) => `${r.name},${r.count}`)
  ];
  return lines.join('\n');
}

export function renderIncidentReportHtml(report: IncidentReport): string {
  const timelineRows = report.timeline
    .map((entry) => `<tr><td>${new Date(entry.at).toLocaleString()}</td><td>${escapeHtml(entry.kind)}</td><td>${escapeHtml(entry.description)}</td></tr>`)
    .join('');
  const alertRows = report.alerts
    .map((alert) => `<tr><td>${escapeHtml(alert.title)}</td><td>${alert.severity}</td><td>${alert.status}</td><td>${alert.riskScore}</td></tr>`)
    .join('');

  return `<!doctype html><html><head><meta charset="utf-8"><title>Incident Report — ${escapeHtml(report.incident.title)}</title>
<style>body{font-family:Arial,sans-serif;max-width:900px;margin:40px auto;color:#172033}
h1{color:#0b5cff}table{width:100%;border-collapse:collapse;margin:12px 0 24px}
th,td{border-bottom:1px solid #e4e8ef;padding:10px;text-align:left}.meta{color:#64748b}</style></head><body>
<p class="meta">Generated ${new Date(report.generatedAt).toLocaleString()}</p>
<h1>Incident Report: ${escapeHtml(report.incident.title)}</h1>
<p>Priority: <strong>${report.incident.priority}</strong> — Status: <strong>${report.incident.status}</strong></p>
${report.incident.notes ? `<p>${escapeHtml(report.incident.notes)}</p>` : ''}
<h2>MITRE mapping</h2>
<p>Tactics: ${report.mitreTactics.join(', ') || 'none'}<br/>Techniques: ${report.mitreTechniques.join(', ') || 'none'}</p>
<h2>Linked alerts</h2>
<table><thead><tr><th>Title</th><th>Severity</th><th>Status</th><th>Risk</th></tr></thead><tbody>${alertRows || '<tr><td colspan="4">None linked</td></tr>'}</tbody></table>
<h2>Timeline</h2>
<table><thead><tr><th>When</th><th>Type</th><th>Description</th></tr></thead><tbody>${timelineRows}</tbody></table>
</body></html>`;
}
