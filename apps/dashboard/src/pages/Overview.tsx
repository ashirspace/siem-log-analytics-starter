import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { apiV2 } from '../lib/apiClient';
import type { OverviewData } from '../types-v2';
import { ErrorState, LoadingState } from '../components/StateViews';

export function OverviewPage() {
  const { data, error, isLoading } = useQuery({
    queryKey: ['overview'],
    queryFn: () => apiV2<OverviewData>('/api/v2/overview'),
    refetchInterval: 15_000
  });

  if (isLoading) return <LoadingState label="Loading overview…" />;
  if (error) return <ErrorState error={error} />;
  if (!data) return null;

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">ABP SIEM production pilot</p>
          <h1>Overview</h1>
          <p className="page-description">Ingestion, alerting, source coverage, and the 72-hour hot-log window at a glance.</p>
        </div>
      </div>

      <div className="metric-grid">
        <div className="metric">
          <p>Events in last hour</p>
          <strong>{data.eventsLastHour.toLocaleString()}</strong>
          <span>{data.logsPerMinute} logs/minute</span>
        </div>
        <div className="metric">
          <p>Events in last 24 hours</p>
          <strong>{data.eventsLast24Hours.toLocaleString()}</strong>
          <span>Hot storage retains 72 hours</span>
        </div>
        <div className="metric">
          <p>Open alerts</p>
          <strong>{data.openAlerts}</strong>
          <span>open, acknowledged, investigating, contained</span>
        </div>
        <div className="metric critical">
          <p>Critical alerts</p>
          <strong>{data.criticalAlerts}</strong>
          <span>severity critical, still open</span>
        </div>
        <div className="metric">
          <p>Connected sources</p>
          <strong>{data.connectedSources}</strong>
          <span>{data.disconnectedSources} disconnected</span>
        </div>
      </div>

      <div className="two-column">
        <section className="panel">
          <div className="panel-heading">
            <h2>Alerts by severity</h2>
          </div>
          <div style={{ padding: 18 }} className="ranked-list">
            {data.alertsBySeverity.length === 0 && <div className="empty">No alerts yet.</div>}
            {data.alertsBySeverity.map((row) => {
              const max = Math.max(...data.alertsBySeverity.map((r) => r.value), 1);
              return (
                <div className="rank-row" key={row.severity}>
                  <span className={`severity ${row.severity}`}>{row.severity}</span>
                  <div>
                    <i style={{ width: `${(row.value / max) * 100}%` }} />
                  </div>
                  <strong>{row.value}</strong>
                </div>
              );
            })}
          </div>
        </section>

        <section className="panel">
          <div className="panel-heading">
            <h2>Top firing rules</h2>
          </div>
          <div style={{ padding: 18 }} className="ranked-list">
            {data.topRules.length === 0 && <div className="empty">No alerts fired yet.</div>}
            {data.topRules.map((rule) => {
              const max = Math.max(...data.topRules.map((r) => r.value), 1);
              return (
                <div className="rank-row" key={rule.ruleKey}>
                  <span>{rule.name}</span>
                  <div>
                    <i style={{ width: `${(rule.value / max) * 100}%` }} />
                  </div>
                  <strong>{rule.value}</strong>
                </div>
              );
            })}
          </div>
        </section>
      </div>

      <section className="panel chart-panel">
        <div className="panel-heading">
          <h2>Recent critical alerts</h2>
          <Link to="/alerts">View all</Link>
        </div>
        {data.recentCriticalAlerts.length === 0 ? (
          <div className="empty">No critical alerts.</div>
        ) : (
          <div className="alert-list">
            {data.recentCriticalAlerts.map((alert) => (
              <Link to={`/alerts/${alert.id}`} key={alert.id} style={{ textDecoration: 'none', color: 'inherit' }}>
                <div className="alert-card critical">
                  <div className="alert-top">
                    <span className="severity critical">{alert.severity}</span>
                    <span>{new Date(alert.createdAt).toLocaleString()}</span>
                  </div>
                  <h3>{alert.title}</h3>
                  <p>{alert.explanation}</p>
                </div>
              </Link>
            ))}
          </div>
        )}
      </section>

      <section className="panel">
        <div className="panel-heading">
          <h2>Source health</h2>
          <Link to="/sources">View all</Link>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Source</th>
                <th>Type</th>
                <th>Last event</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {data.sourceHealth.map((source) => (
                <tr key={source.id}>
                  <td>{source.name}</td>
                  <td>{source.sourceType}</td>
                  <td>{source.lastEventAt ? new Date(source.lastEventAt).toLocaleString() : 'never'}</td>
                  <td>
                    <span className={`severity ${source.silent ? 'high' : 'info'}`}>{source.silent ? 'silent' : 'active'}</span>
                  </td>
                </tr>
              ))}
              {data.sourceHealth.length === 0 && (
                <tr>
                  <td colSpan={4} className="empty">
                    No sources registered yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}
