import { useState } from 'react';
import { api } from '../api';
import { API_URL, apiV2, getAccessToken } from '../lib/apiClient';
import type { ReportSummary } from '../types';

/**
 * The executive-summary view here still generates from the legacy (now Postgres-backed, see
 * docs/IMPLEMENTATION_STATUS.md) v1 report endpoint for its on-page numbers. PDF export goes
 * through the real, persisted /api/v2/reports/* endpoints instead, since that's the path that
 * actually renders and stores a PDF file server-side (apps/api/src/lib/reports/render-pdf.ts).
 */
export function ReportsPage() {
  const [report, setReport] = useState<ReportSummary | null>(null);
  const [hours, setHours] = useState(24);
  const [busy, setBusy] = useState(false);
  const [pdfBusy, setPdfBusy] = useState(false);
  const [error, setError] = useState('');

  async function generate() {
    setBusy(true);
    setError('');
    try {
      setReport(await api.report(hours));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to generate report');
    } finally {
      setBusy(false);
    }
  }

  function download() {
    if (!report) return;
    const html = buildReportHtml(report);
    const blob = new Blob([html], { type: 'text/html' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `siem-security-report-${new Date().toISOString().slice(0, 10)}.html`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  async function downloadPdf() {
    setPdfBusy(true);
    setError('');
    try {
      const reportRow = await apiV2<{ id: string }>('/api/v2/reports/generate', {
        method: 'POST',
        body: JSON.stringify({ hours, format: 'pdf' })
      });
      const response = await fetch(`${API_URL}/api/v2/reports/${reportRow.id}/download`, {
        headers: { authorization: `Bearer ${getAccessToken() ?? ''}` }
      });
      if (!response.ok) throw new Error(`PDF download failed: ${response.status}`);
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `soc-summary-${new Date().toISOString().slice(0, 10)}.pdf`;
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to generate PDF report');
    } finally {
      setPdfBusy(false);
    }
  }

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">Reporting</p>
          <h1>Security reports</h1>
          <p className="page-description">Create clear security summaries for stakeholders and investigations.</p>
        </div>
        <div className="top-actions">
          <select value={hours} onChange={(event) => setHours(Number(event.target.value))}>
            <option value={24}>Last 24 hours</option>
            <option value={168}>Last 7 days</option>
            <option value={720}>Last 30 days</option>
          </select>
          <button onClick={generate} disabled={busy}>
            {busy ? 'Building…' : 'Generate report'}
          </button>
        </div>
      </div>

      {error && <div className="error-banner">{error}</div>}

      {!report && <div className="empty">Generate a report to see a summary here.</div>}

      {report && (
        <section className="panel chart-panel">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">Last {report.windowHours} hours</p>
              <h2>Executive summary</h2>
            </div>
            <div className="top-actions">
              <button className="secondary" onClick={download}>
                Download HTML
              </button>
              <button className="secondary" onClick={downloadPdf} disabled={pdfBusy}>
                {pdfBusy ? 'Building PDF…' : 'Download PDF'}
              </button>
            </div>
          </div>
          <div style={{ padding: 18 }}>
            <p className="summary">{report.executiveSummary}</p>
            <div className="report-metrics">
              <div className="metric">
                <p>Events</p>
                <strong>{report.totalEvents}</strong>
              </div>
              <div className="metric">
                <p>Alerts</p>
                <strong>{report.totalAlerts}</strong>
                <span>{report.openAlerts} open</span>
              </div>
              <div className={`metric ${report.criticalAlerts > 0 ? 'critical' : ''}`}>
                <p>Critical</p>
                <strong>{report.criticalAlerts}</strong>
              </div>
            </div>
            <h3>Top detection rules</h3>
            <RankedList items={report.topRules} />
            <h3>Top source IPs</h3>
            <RankedList items={report.topSourceIps} />
            <h3>Recommended actions</h3>
            <ol className="recommendations">
              {report.recommendations.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ol>
          </div>
        </section>
      )}
    </>
  );
}

function RankedList({ items }: { items: Array<{ name: string; count: number }> }) {
  if (!items.length) return <p className="muted">No data available.</p>;
  const max = Math.max(...items.map((item) => item.count), 1);
  return (
    <div className="ranked-list">
      {items.map((item) => (
        <div className="rank-row" key={item.name}>
          <span>{item.name}</span>
          <div>
            <i style={{ width: `${(item.count / max) * 100}%` }} />
          </div>
          <strong>{item.count}</strong>
        </div>
      ))}
    </div>
  );
}

function buildReportHtml(report: ReportSummary) {
  const rows = (items: Array<{ name: string; count: number }>) =>
    items.map((item) => `<tr><td>${escapeHtml(item.name)}</td><td>${item.count}</td></tr>`).join('');
  return `<!doctype html><html><head><meta charset="utf-8"><title>SIEM Security Report</title><style>body{font-family:Arial,sans-serif;max-width:900px;margin:40px auto;color:#172033}h1{color:#0b5cff}.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}.card{border:1px solid #dce3ee;border-radius:12px;padding:16px}.card strong{font-size:32px;display:block}table{width:100%;border-collapse:collapse;margin:12px 0 24px}th,td{border-bottom:1px solid #e4e8ef;padding:10px;text-align:left}.meta{color:#64748b}.critical{color:#b91c1c}</style></head><body><p class="meta">Generated ${new Date(report.generatedAt).toLocaleString()}</p><h1>SIEM Security Analysis Report</h1><p>${escapeHtml(report.executiveSummary)}</p><div class="grid"><div class="card"><span>Events</span><strong>${report.totalEvents}</strong></div><div class="card"><span>Alerts</span><strong>${report.totalAlerts}</strong></div><div class="card"><span>Critical</span><strong class="critical">${report.criticalAlerts}</strong></div></div><h2>Severity distribution</h2><table><tbody>${Object.entries(report.severityCounts).map(([name, count]) => `<tr><td>${name}</td><td>${count}</td></tr>`).join('')}</tbody></table><h2>Top rules</h2><table><tbody>${rows(report.topRules)}</tbody></table><h2>Top source IPs</h2><table><tbody>${rows(report.topSourceIps)}</tbody></table><h2>Recommendations</h2><ol>${report.recommendations.map((item) => `<li>${escapeHtml(item)}</li>`).join('')}</ol></body></html>`;
}

function escapeHtml(value: string) {
  return value.replace(/[&<>'"]/g, (character) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' }[character] ?? character));
}
