import { useEffect, useMemo, useState } from 'react';
import { api } from '../api';
import { apiV2 } from '../lib/apiClient';
import { socket, useConnectionStatus } from '../lib/socket';
import type { ConnectionType, LogEvent, Severity } from '../types';

const severities: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
const connectionLabels: Record<ConnectionType, string> = {
  direct: 'Direct',
  third_party: 'Third-party',
  vpn: 'VPN',
  proxy: 'Proxy',
  tor: 'Tor',
  bot: 'Bot',
  unknown: 'Not provided'
};

function formatRegion(log: LogEvent): string {
  const parts = [log.city, log.region, log.country].filter(
    (value, index, values): value is string => Boolean(value) && values.indexOf(value) === index
  );
  return parts.length > 0 ? parts.join(', ') : 'Not available';
}

function actorFor(log: LogEvent): { primary: string; secondary?: string } {
  if (log.user) {
    return { primary: log.user, secondary: log.sourceIp };
  }
  if (log.sourceIp) {
    return { primary: log.sourceIp, secondary: log.host };
  }
  return {
    primary: log.host ?? log.service ?? log.source ?? 'Unknown actor',
    secondary: log.host ? (log.service ?? log.source) : undefined
  };
}

function eventTime(timestamp: string): { date: string; time: string } {
  const value = new Date(timestamp);
  if (Number.isNaN(value.getTime())) return { date: 'Unknown date', time: 'Invalid time' };
  return {
    date: new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' }).format(value),
    time: new Intl.DateTimeFormat(undefined, {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit'
    }).format(value)
  };
}

/**
 * Reads the durable MySQL pipeline: the initial load is a real events-table query
 * (GET /api/v2/events), and the authenticated live Socket.IO 'log:new' stream is bridged from the same
 * siem.logs.normalized broker subject the worker publishes to after parsing/redaction — not a
 * separate in-memory path. Log Search shares this page with a text/severity filter rather than
 * a separate route, since both operate on the same live-loaded buffer.
 */
export function LiveLogsPage() {
  const [logs, setLogs] = useState<LogEvent[]>([]);
  const connectionStatus = useConnectionStatus();
  const [paused, setPaused] = useState(false);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState<'all' | Severity>('all');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState('');

  useEffect(() => {
    apiV2<LogEvent[]>('/api/v2/events?limit=300').then(setLogs).catch((err: Error) => setError(err.message));

    const onLogNew = (event: LogEvent) => {
      setLogs((current) =>
        paused ? current : [event, ...current.filter((item) => item.id !== event.id)].slice(0, 500)
      );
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
        log.connectionType,
        log.country,
        log.region,
        log.city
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

      {import.meta.env.DEV && (
        <section className="attack-lab">
          <div>
            <p className="eyebrow">Development testing lab</p>
            <h2>Generate safe synthetic events</h2>
            <p>Available only in development. These buttons create demo records and do not execute attacks.</p>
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
      )}

      <section className="panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">Live connection: {connectionStatus}</p>
            <h2>Event explorer</h2>
          </div>
          <span className="count-pill">{filteredLogs.length}</span>
        </div>
        <div className="filters">
          <input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search actor, IP, source, region or message" />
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
                <th title="Direct, third-party, VPN, or not provided">Source</th>
                <th>Actor / IP address</th>
                <th>Message</th>
                <th>Region</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {filteredLogs.slice(0, 150).map((log) => {
                const occurredAt = eventTime(log.timestamp);
                const actor = actorFor(log);
                return (
                  <tr key={log.id}>
                    <td className="event-time">
                      <strong className="mono">{occurredAt.time}</strong>
                      <small>{occurredAt.date}</small>
                    </td>
                    <td>
                      <span className={`severity ${log.severity}`}>{log.severity === 'info' ? 'Informational' : log.severity}</span>
                    </td>
                    <td>
                      <span className={`connection-type ${log.connectionType}`}>{connectionLabels[log.connectionType]}</span>
                      <small>{log.service ?? log.source}</small>
                    </td>
                    <td>
                      <strong className="mono">{actor.primary}</strong>
                      {actor.secondary && <small className="mono">{actor.secondary}</small>}
                    </td>
                    <td className="message-cell">{log.message}</td>
                    <td className="region-cell">
                      <strong>{formatRegion(log)}</strong>
                      {log.region !== 'Local network' && log.country && (
                        <small>
                          Approximate IP location
                          {log.geoAccuracyRadiusKm ? ` · within about ${Math.round(log.geoAccuracyRadiusKm)} km` : ''}
                        </small>
                      )}
                    </td>
                    <td>
                      <button className="secondary" onClick={() => copyRow(log)} style={{ padding: '4px 8px', fontSize: 11 }}>
                        Copy
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {filteredLogs.length === 0 && <div className="empty">No matching events.</div>}
        </div>
      </section>
    </>
  );
}
