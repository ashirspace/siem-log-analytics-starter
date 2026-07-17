import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { apiV2 } from '../lib/apiClient';
import type { AlertStatus, AlertV2 } from '../types-v2';
import { EmptyState, ErrorState, LoadingState } from '../components/StateViews';

const STATUS_OPTIONS: Array<'all' | AlertStatus> = [
  'all',
  'open',
  'acknowledged',
  'investigating',
  'contained',
  'resolved',
  'false_positive',
  'closed',
  'reopened'
];

export function AlertsPage() {
  const [status, setStatus] = useState<'all' | AlertStatus>('all');

  const { data, error, isLoading } = useQuery({
    queryKey: ['alerts', status],
    queryFn: () => apiV2<AlertV2[]>(`/api/v2/alerts?limit=200${status !== 'all' ? `&status=${status}` : ''}`),
    refetchInterval: 10_000
  });

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">Alert queue</p>
          <h1>Alerts</h1>
        </div>
        <div className="top-actions">
          <select value={status} onChange={(event) => setStatus(event.target.value as typeof status)}>
            {STATUS_OPTIONS.map((option) => (
              <option key={option} value={option}>
                {option === 'all' ? 'All statuses' : option}
              </option>
            ))}
          </select>
        </div>
      </div>

      {isLoading && <LoadingState label="Loading alerts…" />}
      {error && <ErrorState error={error} />}
      {data && data.length === 0 && <EmptyState label="No alerts match this filter." />}

      {data && data.length > 0 && (
        <div className="alert-list">
          {data.map((alert) => (
            <Link to={`/alerts/${alert.id}`} key={alert.id} style={{ textDecoration: 'none', color: 'inherit' }}>
              <div className={`alert-card ${alert.severity}`}>
                <div className="alert-top">
                  <span className={`severity ${alert.severity}`}>{alert.severity}</span>
                  <span>{new Date(alert.createdAt).toLocaleString()}</span>
                </div>
                <h3>{alert.title}</h3>
                <p>{alert.explanation}</p>
                <div className="alert-meta">
                  <span>Risk {alert.riskScore}</span>
                  <span>{alert.eventCount} event(s)</span>
                  <span>{alert.status}</span>
                </div>
                <div className="tags">
                  {alert.mitreTechniques.map((technique) => (
                    <span key={technique}>{technique}</span>
                  ))}
                </div>
              </div>
            </Link>
          ))}
        </div>
      )}
    </>
  );
}
