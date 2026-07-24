import { useEffect, useMemo, useState } from 'react';
import { api } from '../api';
import { socket, useConnectionStatus } from '../lib/socket';
import type { LogEvent, Severity } from '../types';

const severities: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

/**
 * Reads the durable Postgres pipeline: the initial load is a real events-table query
 * (GET /api/logs), and the live Socket.IO 'log:new' stream is bridged from the same
 * siem.logs.normalized NATS subject the worker publishes to after parsing/redaction — not a
 * separate in-memory path. Log Search shares this page with a text/severity filter rather than
 * a separate route, since both operate on the same live-loaded buffer.
 */
export function LiveLogsPage() {
  const [logs, setLogs] = useState<LogEvent[]>([]);
  const connected = useConnectionStatus();
  const [paused, setPaused] = useState(false);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState<'all' | Severity>('all');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState('');

  useEffect(() => {
    api.logs().then(setLogs).catch((err: Error) => setError(err.message));

    const onLogNew = (event: LogEvent) => {
      setLogs((current) => (paused ? current : [event, ...current].slice(0, 500)));
    };
    socket.on('log:new', onLogNew);
    return () => {
      socket.off('log:new', onLogNew);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [paused]);

  const filteredLogs = useMemo(() => {
    const term = search.trim().toLowerCase();
    return logs.filter((log) => {
      if (severity !== 'all' && log.severity !== severity) return false;
      if (!term) return true;
      return [
        log.message,
        log.source,
        log.service,
        log.host,
        log.sourceIp,
        log.user,
        log.country,
        log.access?.networkType,
        log.access?.channel,
        log.client?.name,
        log.attack?.method,
        log.attack?.technique
      ]
        .filter(Boolean)
        .some((value) => String(value).toLowerCase().includes(term));
    });
  }, [logs, search, severity]);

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

  function copyRow(log: LogEvent) {
    void navigator.clipboard.writeText(JSON.stringify(log, null, 2));
  }

  function exportVisible() {
    const blob = new Blob([JSON.stringify(filteredLogs, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `siem-logs-${new Date().toISOString().slice(0, 19)}.json`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">Streaming data</p>
          <h1>Live Logs</h1>
          <p className="page-description">Search normalized security events as they arrive across your environment.</p>
        </div>
        <div className="top-actions">
          <button className="secondary" onClick={() => setPaused((value) => !value)}>
            {paused ? 'Resume' : 'Pause'}
          </button>
          <button className="secondary" onClick={exportVisible}>
            Export visible
          </button>
        </div>
      </div>

      {error && <div className="error-banner">{error}</div>}

      <section className="attack-lab">
        <div>
          <p className="eyebrow">Testing lab</p>
          <h2>Generate safe synthetic events</h2>
          <p>These buttons only create demo log records. They do not execute real attacks.</p>
        </div>
        <div className="attack-buttons">
          <button className="secondary attack" onClick={() => generate('normal')} disabled={!!busy}>
            Normal traffic
          </button>
          <button className="attack" onClick={() => generate('bruteforce')} disabled={!!busy}>
            Brute-force sequence
          </button>
          <button className="attack" onClick={() => generate('webattack')} disabled={!!busy}>
            SQL injection
          </button>
          <button className="attack" onClick={() => generate('powershell')} disabled={!!busy}>
            Suspicious PowerShell
          </button>
          <button className="attack" onClick={() => generate('privilege')} disabled={!!busy}>
            Privilege change
          </button>
        </div>
      </section>

      <section className="panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">{connected ? 'Connected' : 'Reconnecting…'}</p>
            <h2>Event explorer</h2>
          </div>
          <span className="count-pill">{filteredLogs.length}</span>
        </div>
        <div className="filters">
          <input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search IP, host, user or message" />
          <select value={severity} onChange={(event) => setSeverity(event.target.value as 'all' | Severity)}>
            <option value="all">All severity</option>
            {severities.map((item) => (
              <option value={item} key={item}>
                {item}
              </option>
            ))}
          </select>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Severity</th>
                <th>Source</th>
                <th>Actor</th>
                <th>Access path</th>
                <th>Attack</th>
                <th>Message</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {filteredLogs.slice(0, 150).map((log) => (
                <tr key={log.id}>
                  <td className="mono">{new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' }).format(new Date(log.timestamp))}</td>
                  <td>
                    <span className={`severity ${log.severity}`}>{log.severity}</span>
                  </td>
                  <td>
                    <strong>{log.service ?? log.source}</strong>
                    <small>{log.host ?? log.sourceType}</small>
                  </td>
                  <td>
                    <span className="mono">{log.sourceIp ?? log.user ?? '—'}</span>
                    <small>{[log.country, log.access?.networkType].filter(Boolean).join(' / ') || 'unknown network'}</small>
                  </td>
                  <td>
                    <strong>{log.access?.channel?.replace(/-/g, ' ') ?? 'unknown'}</strong>
                    <small>{log.client?.name ?? log.client?.type ?? log.userAgent ?? 'unknown client'}</small>
                  </td>
                  <td>
                    <strong>{log.attack?.method?.replace(/-/g, ' ') ?? log.eventType}</strong>
                    <small>
                      {log.attack?.technique?.replace(/-/g, ' ') ||
                        [log.httpMethod, log.httpPath].filter(Boolean).join(' ') ||
                        '—'}
                    </small>
                  </td>
                  <td className="message-cell">{log.message}</td>
                  <td>
                    <button className="secondary" onClick={() => copyRow(log)} style={{ padding: '4px 8px', fontSize: 11 }}>
                      Copy
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {filteredLogs.length === 0 && <div className="empty">No matching events.</div>}
        </div>
      </section>
    </>
  );
}
