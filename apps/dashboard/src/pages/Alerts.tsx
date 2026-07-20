import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { apiV2 } from '../lib/apiClient';
import type { AlertStatus, AlertV2 } from '../types-v2';
import { EmptyState, ErrorState, LoadingState } from '../components/StateViews';

const BULK_ACTIONS: Array<{ label: string; status: AlertStatus }> = [
  { label: 'Acknowledge', status: 'acknowledged' },
  { label: 'Resolve', status: 'resolved' },
  { label: 'Close', status: 'closed' }
];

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
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const queryClient = useQueryClient();

  const { data, error, isLoading } = useQuery({
    queryKey: ['alerts', status],
    queryFn: () => apiV2<AlertV2[]>(`/api/v2/alerts?limit=200${status !== 'all' ? `&status=${status}` : ''}`),
    refetchInterval: 10_000
  });

  const bulkStatusMutation = useMutation({
    mutationFn: (newStatus: AlertStatus) =>
      apiV2('/api/v2/alerts/bulk-status', { method: 'PATCH', body: JSON.stringify({ ids: [...selected], status: newStatus }) }),
    onSuccess: () => {
      setSelected(new Set());
      void queryClient.invalidateQueries({ queryKey: ['alerts'] });
    }
  });

  function toggleOne(id: string, checked: boolean) {
    setSelected((current) => {
      const next = new Set(current);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  }

  function toggleAllVisible(checked: boolean) {
    if (!data) return;
    setSelected(checked ? new Set(data.map((alert) => alert.id)) : new Set());
  }

  const allVisibleSelected = Boolean(data && data.length > 0 && data.every((alert) => selected.has(alert.id)));

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">Alert queue</p>
          <h1>Alerts</h1>
          <p className="page-description">Review, prioritize, and resolve detection signals from one focused queue.</p>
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
      {bulkStatusMutation.error && <div className="error-banner">{(bulkStatusMutation.error as Error).message}</div>}
      {data && data.length === 0 && <EmptyState label="No alerts match this filter." />}

      {data && data.length > 0 && (
        <>
          <div className="bulk-toolbar">
            <label className="bulk-select-all">
              <input type="checkbox" checked={allVisibleSelected} onChange={(event) => toggleAllVisible(event.target.checked)} />
              {selected.size > 0 ? `${selected.size} selected` : 'Select all'}
            </label>
            {selected.size > 0 && (
              <div className="bulk-actions">
                {BULK_ACTIONS.map((action) => (
                  <button
                    key={action.status}
                    className="secondary"
                    disabled={bulkStatusMutation.isPending}
                    onClick={() => bulkStatusMutation.mutate(action.status)}
                  >
                    {action.label}
                  </button>
                ))}
                <button className="secondary" onClick={() => setSelected(new Set())}>
                  Clear
                </button>
              </div>
            )}
          </div>

          <div className="alert-list">
            {data.map((alert) => (
              <div className={`alert-card ${alert.severity}`} key={alert.id}>
                <div className="alert-top">
                  <label className="alert-checkbox" onClick={(event) => event.stopPropagation()}>
                    <input
                      type="checkbox"
                      checked={selected.has(alert.id)}
                      onChange={(event) => toggleOne(alert.id, event.target.checked)}
                    />
                  </label>
                  <span className={`severity ${alert.severity}`}>{alert.severity}</span>
                  <span>{new Date(alert.createdAt).toLocaleString()}</span>
                </div>
                <Link to={`/alerts/${alert.id}`} style={{ textDecoration: 'none', color: 'inherit' }}>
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
                </Link>
              </div>
            ))}
          </div>
        </>
      )}
    </>
  );
}
