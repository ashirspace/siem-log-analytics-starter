import { useEffect, useMemo, useState } from 'react';
import { io } from 'socket.io-client';
import { API_URL, api } from './api';
import type { Alert, LogEvent, ReportSummary, Severity } from './types';

const severities: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export default function App() {
  const [logs, setLogs] = useState<LogEvent[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [connected, setConnected] = useState(false);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState<'all' | Severity>('all');
  const [busy, setBusy] = useState('');
  const [report, setReport] = useState<ReportSummary | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    Promise.all([api.logs(), api.alerts()])
      .then(([initialLogs, initialAlerts]) => {
        setLogs(initialLogs);
        setAlerts(initialAlerts);
      })
      .catch((err: Error) => setError(err.message));

    const socket = io(API_URL, { transports: ['websocket', 'polling'] });
    socket.on('connect', () => setConnected(true));
    socket.on('disconnect', () => setConnected(false));
    socket.on('log:new', (event: LogEvent) => setLogs((current) => [event, ...current].slice(0, 500)));
    socket.on('alert:new', (alert: Alert) => setAlerts((current) => [alert, ...current].slice(0, 200)));
    socket.on('alert:updated', (alert: Alert) => setAlerts((current) => current.map((item) => item.id === alert.id ? alert : item)));
    return () => { socket.close(); };
  }, []);

  const filteredLogs = useMemo(() => {
    const term = search.trim().toLowerCase();
    return logs.filter((log) => {
      if (severity !== 'all' && log.severity !== severity) return false;
      if (!term) return true;
      return [log.message, log.source, log.service, log.host, log.sourceIp, log.user]
        .filter(Boolean)
        .some((value) => String(value).toLowerCase().includes(term));
    });
  }, [logs, search, severity]);

  const stats = useMemo(() => {
    const lastMinute = Date.now() - 60_000;
    return {
      events: logs.length,
      openAlerts: alerts.filter((alert) => alert.status === 'open').length,
      critical: alerts.filter((alert) => alert.severity === 'critical' && alert.status !== 'closed').length,
      eps: logs.filter((log) => Date.parse(log.timestamp) >= lastMinute).length / 60,
      sources: new Set(logs.map((log) => log.source)).size
    };
  }, [logs, alerts]);

  const timeline = useMemo(() => buildTimeline(logs), [logs]);

  async function generate(type: string) {
    setBusy(type);
    setError('');
    try {
      await api.generate(type);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to generate logs');
    } finally {
      setBusy('');
    }
  }

  async function generateReport() {
    setBusy('report');
    setError('');
    try {
      setReport(await api.report(24));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to generate report');
    } finally {
      setBusy('');
    }
  }

  async function updateAlert(id: string, status: Alert['status']) {
    try {
      const updated = await api.updateAlert(id, status);
      setAlerts((current) => current.map((item) => item.id === id ? updated : item));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update alert');
    }
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand"><span className="brand-mark">S</span><div><strong>SentinelFlow</strong><small>Security Operations</small></div></div>
        <nav>
          <a className="active" href="#dashboard">Overview</a>
          <a href="#events">Live Events</a>
          <a href="#alerts">Alerts</a>
          <a href="#reports">Reports</a>
          <a href="#sources">Log Sources</a>
          <a href="#rules">Detection Rules</a>
        </nav>
        <div className="sidebar-footer">
          <span className={`status-dot ${connected ? 'online' : ''}`} />
          <div><strong>{connected ? 'Live stream connected' : 'Reconnecting…'}</strong><small>Socket.IO channel</small></div>
        </div>
      </aside>

      <main>
        <header className="topbar">
          <div><p className="eyebrow">Security Operations Center</p><h1>Real-time Log Analysis</h1></div>
          <div className="top-actions">
            <button className="secondary" onClick={() => generate('normal')} disabled={!!busy}>Generate Normal Logs</button>
            <button onClick={generateReport} disabled={!!busy}>{busy === 'report' ? 'Building…' : 'Generate 24h Report'}</button>
          </div>
        </header>

        {error && <div className="error-banner">{error}</div>}

        <section className="metric-grid" id="dashboard">
          <Metric label="Events in view" value={stats.events.toLocaleString()} hint="Last 500 loaded" />
          <Metric label="Open alerts" value={stats.openAlerts.toString()} hint="Needs analyst review" danger={stats.openAlerts > 0} />
          <Metric label="Critical alerts" value={stats.critical.toString()} hint="Immediate action" critical={stats.critical > 0} />
          <Metric label="Events / second" value={stats.eps.toFixed(2)} hint={`${stats.sources} active sources`} />
        </section>

        <section className="panel chart-panel">
          <div className="panel-heading"><div><p className="eyebrow">Telemetry</p><h2>Event volume — last 12 minutes</h2></div><span className="live-pill"><i /> LIVE</span></div>
          <Timeline points={timeline} />
        </section>

        <section className="attack-lab">
          <div><p className="eyebrow">Testing lab</p><h2>Generate safe synthetic attacks</h2><p>These buttons only create demo log records. They do not execute attacks.</p></div>
          <div className="attack-buttons">
            <button className="attack" onClick={() => generate('bruteforce')} disabled={!!busy}>Brute-force sequence</button>
            <button className="attack" onClick={() => generate('webattack')} disabled={!!busy}>SQL injection log</button>
            <button className="attack" onClick={() => generate('powershell')} disabled={!!busy}>Suspicious PowerShell</button>
            <button className="attack" onClick={() => generate('privilege')} disabled={!!busy}>Privilege change</button>
          </div>
        </section>

        <div className="two-column">
          <section className="panel" id="alerts">
            <div className="panel-heading"><div><p className="eyebrow">Detections</p><h2>Active alerts</h2></div><span className="count-pill">{alerts.length}</span></div>
            <div className="alert-list">
              {alerts.length === 0 && <Empty text="No alerts yet. Generate an attack sequence to test the rule engine." />}
              {alerts.slice(0, 12).map((alert) => (
                <article className={`alert-card ${alert.severity}`} key={alert.id}>
                  <div className="alert-top"><SeverityBadge severity={alert.severity} /><span>Risk {alert.riskScore}</span></div>
                  <h3>{alert.title}</h3>
                  <p>{alert.description}</p>
                  <div className="alert-meta"><span>{alert.ruleId}</span><span>{formatTime(alert.createdAt)}</span></div>
                  <div className="tags">{alert.mitreTactics.map((tag) => <span key={tag}>{tag}</span>)}</div>
                  <div className="alert-actions">
                    <select value={alert.status} onChange={(event) => updateAlert(alert.id, event.target.value as Alert['status'])}>
                      <option value="open">Open</option>
                      <option value="acknowledged">Acknowledged</option>
                      <option value="closed">Closed</option>
                    </select>
                  </div>
                </article>
              ))}
            </div>
          </section>

          <section className="panel" id="events">
            <div className="panel-heading"><div><p className="eyebrow">Streaming data</p><h2>Live event explorer</h2></div><span className="count-pill">{filteredLogs.length}</span></div>
            <div className="filters">
              <input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search IP, host, user or message" />
              <select value={severity} onChange={(event) => setSeverity(event.target.value as 'all' | Severity)}>
                <option value="all">All severity</option>
                {severities.map((item) => <option value={item} key={item}>{item}</option>)}
              </select>
            </div>
            <div className="table-wrap">
              <table>
                <thead><tr><th>Time</th><th>Severity</th><th>Source</th><th>Actor</th><th>Message</th></tr></thead>
                <tbody>
                  {filteredLogs.slice(0, 100).map((log) => (
                    <tr key={log.id}>
                      <td className="mono">{formatTime(log.timestamp)}</td>
                      <td><SeverityBadge severity={log.severity} /></td>
                      <td><strong>{log.service ?? log.source}</strong><small>{log.host ?? log.sourceType}</small></td>
                      <td className="mono">{log.sourceIp ?? log.user ?? '—'}</td>
                      <td className="message-cell">{log.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {filteredLogs.length === 0 && <Empty text="No matching events." />}
            </div>
          </section>
        </div>
      </main>

      {report && <ReportModal report={report} onClose={() => setReport(null)} />}
    </div>
  );
}

function Metric({ label, value, hint, danger, critical }: { label: string; value: string; hint: string; danger?: boolean; critical?: boolean }) {
  return <article className={`metric ${critical ? 'critical' : danger ? 'danger' : ''}`}><p>{label}</p><strong>{value}</strong><span>{hint}</span></article>;
}

function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`severity ${severity}`}>{severity}</span>;
}

function Empty({ text }: { text: string }) {
  return <div className="empty">{text}</div>;
}

function Timeline({ points }: { points: number[] }) {
  const width = 900;
  const height = 180;
  const max = Math.max(...points, 1);
  const path = points.map((value, index) => {
    const x = (index / Math.max(points.length - 1, 1)) * width;
    const y = height - (value / max) * (height - 20) - 10;
    return `${index === 0 ? 'M' : 'L'} ${x} ${y}`;
  }).join(' ');
  return <div className="timeline"><svg viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none"><defs><linearGradient id="area" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="currentColor" stopOpacity="0.35"/><stop offset="100%" stopColor="currentColor" stopOpacity="0"/></linearGradient></defs><path d={`${path} L ${width} ${height} L 0 ${height} Z`} fill="url(#area)"/><path d={path} fill="none" stroke="currentColor" strokeWidth="3" vectorEffect="non-scaling-stroke"/></svg></div>;
}

function buildTimeline(logs: LogEvent[]): number[] {
  const now = Date.now();
  return Array.from({ length: 12 }, (_, index) => {
    const start = now - (11 - index) * 60_000;
    const end = start + 60_000;
    return logs.filter((log) => {
      const time = Date.parse(log.timestamp);
      return time >= start && time < end;
    }).length;
  });
}

function formatTime(value: string) {
  return new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' }).format(new Date(value));
}

function ReportModal({ report, onClose }: { report: ReportSummary; onClose: () => void }) {
  function download() {
    const html = buildReportHtml(report);
    const blob = new Blob([html], { type: 'text/html' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `siem-security-report-${new Date().toISOString().slice(0, 10)}.html`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  return <div className="modal-backdrop" onMouseDown={onClose}><section className="report-modal" onMouseDown={(event) => event.stopPropagation()}><div className="modal-head"><div><p className="eyebrow">Generated security report</p><h2>Last {report.windowHours} hours</h2></div><button className="icon-button" onClick={onClose}>×</button></div><p className="summary">{report.executiveSummary}</p><div className="report-metrics"><Metric label="Events" value={String(report.totalEvents)} hint="Analyzed"/><Metric label="Alerts" value={String(report.totalAlerts)} hint={`${report.openAlerts} open`}/><Metric label="Critical" value={String(report.criticalAlerts)} hint="Immediate review" critical={report.criticalAlerts > 0}/></div><h3>Top detection rules</h3><RankedList items={report.topRules}/><h3>Top source IPs</h3><RankedList items={report.topSourceIps}/><h3>Recommended actions</h3><ol className="recommendations">{report.recommendations.map((item) => <li key={item}>{item}</li>)}</ol><div className="modal-actions"><button className="secondary" onClick={onClose}>Close</button><button onClick={download}>Download HTML Report</button></div></section></div>;
}

function RankedList({ items }: { items: Array<{ name: string; count: number }> }) {
  if (!items.length) return <p className="muted">No data available.</p>;
  const max = Math.max(...items.map((item) => item.count), 1);
  return <div className="ranked-list">{items.map((item) => <div className="rank-row" key={item.name}><span>{item.name}</span><div><i style={{ width: `${(item.count / max) * 100}%` }}/></div><strong>{item.count}</strong></div>)}</div>;
}

function buildReportHtml(report: ReportSummary) {
  const rows = (items: Array<{ name: string; count: number }>) => items.map((item) => `<tr><td>${escapeHtml(item.name)}</td><td>${item.count}</td></tr>`).join('');
  return `<!doctype html><html><head><meta charset="utf-8"><title>SIEM Security Report</title><style>body{font-family:Arial,sans-serif;max-width:900px;margin:40px auto;color:#172033}h1{color:#0b5cff}.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}.card{border:1px solid #dce3ee;border-radius:12px;padding:16px}.card strong{font-size:32px;display:block}table{width:100%;border-collapse:collapse;margin:12px 0 24px}th,td{border-bottom:1px solid #e4e8ef;padding:10px;text-align:left}.meta{color:#64748b}.critical{color:#b91c1c}</style></head><body><p class="meta">Generated ${new Date(report.generatedAt).toLocaleString()}</p><h1>SIEM Security Analysis Report</h1><p>${escapeHtml(report.executiveSummary)}</p><div class="grid"><div class="card"><span>Events</span><strong>${report.totalEvents}</strong></div><div class="card"><span>Alerts</span><strong>${report.totalAlerts}</strong></div><div class="card"><span>Critical</span><strong class="critical">${report.criticalAlerts}</strong></div></div><h2>Severity distribution</h2><table><tbody>${Object.entries(report.severityCounts).map(([name,count]) => `<tr><td>${name}</td><td>${count}</td></tr>`).join('')}</tbody></table><h2>Top rules</h2><table><tbody>${rows(report.topRules)}</tbody></table><h2>Top source IPs</h2><table><tbody>${rows(report.topSourceIps)}</tbody></table><h2>Recommendations</h2><ol>${report.recommendations.map((item) => `<li>${escapeHtml(item)}</li>`).join('')}</ol></body></html>`;
}

function escapeHtml(value: string) {
  return value.replace(/[&<>'"]/g, (character) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' }[character] ?? character));
}
