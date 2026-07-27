import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useLocation, useNavigate, useParams } from 'react-router';
import { apiV2 } from '../lib/apiClient';
import type { ConnectorRun, ConnectorV2 } from '../types-v2';
import { ErrorState, LoadingState } from '../components/StateViews';

const STATUS_CLASS: Record<string, string> = {
  healthy: 'info',
  degraded: 'medium',
  failing: 'critical',
  disabled: 'low',
  never_run: 'low'
};

export function ConnectorDetailPage() {
  const { id } = useParams<{ id: string }>();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const location = useLocation();
  const [message, setMessage] = useState((location.state as { notice?: string } | null)?.notice ?? '');
  const [oneTimeKey, setOneTimeKey] = useState('');

  const connector = useQuery({
    queryKey: ['connector', id],
    queryFn: () => apiV2<ConnectorV2>(`/api/v2/connectors/${id}`),
    enabled: Boolean(id),
    refetchInterval: 15_000
  });
  const runs = useQuery({
    queryKey: ['connector-runs', id],
    queryFn: () => apiV2<ConnectorRun[]>(`/api/v2/connectors/${id}/runs?limit=50`),
    enabled: Boolean(id),
    refetchInterval: 15_000
  });
  const action = useMutation({
    mutationFn: async (operation: 'test' | 'run' | 'enable' | 'disable' | 'rotate-key' | 'delete') => {
      if (operation === 'delete') return apiV2<void>(`/api/v2/connectors/${id}`, { method: 'DELETE' });
      return apiV2<{ message?: string; plaintext?: string; eventsFetched?: number; eventsPublished?: number }>(`/api/v2/connectors/${id}/${operation}`, { method: 'POST' });
    },
    onSuccess: (result, operation) => {
      if (operation === 'delete') {
        navigate('/connectors');
        return;
      }
      if (result?.plaintext) setOneTimeKey(result.plaintext);
      setMessage(result?.message ?? `${operation.replace('-', ' ')} completed`);
      void queryClient.invalidateQueries({ queryKey: ['connector', id] });
      void queryClient.invalidateQueries({ queryKey: ['connector-runs', id] });
    }
  });

  if (connector.isLoading) return <LoadingState label="Loading connector…" />;
  if (connector.error) return <ErrorState error={connector.error} />;
  if (!connector.data) return null;
  const row = connector.data;

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">{row.connectorType === 'http_pull' ? 'HTTP Pull connector' : 'Webhook connector'}</p>
          <h1>{row.name}</h1>
          <p className="page-description">{row.description || `${row.source} · ${row.sourceType}`}</p>
        </div>
        <div className="top-actions">
          <span className={`severity ${STATUS_CLASS[row.status] ?? 'low'}`}>{row.status.replace('_', ' ')}</span>
          <Link className="button-link secondary-link" to={`/connectors/${row.id}/edit`}>Edit</Link>
        </div>
      </div>

      {(message || action.error) && <div className={action.error ? 'error-banner' : 'success-banner'}>{action.error ? (action.error as Error).message : message}</div>}
      {oneTimeKey && (
        <div className="connector-key-warning">
          <strong>Copy this rotated key now:</strong>
          <code>{oneTimeKey}</code>
          <button onClick={() => void navigator.clipboard.writeText(oneTimeKey)}>Copy</button>
        </div>
      )}

      <div className="connector-detail-grid">
        <section className="panel connector-status-card">
          <div className="panel-heading"><h2>Status</h2></div>
          <dl>
            <Metric label="Health" value={row.status.replace('_', ' ')} />
            <Metric label="Enabled" value={row.enabled ? 'Yes' : 'No'} />
            <Metric label="Last success" value={formatDate(row.lastSuccessAt)} />
            <Metric label="Last event" value={formatDate(row.lastEventAt)} />
            <Metric label="Events received" value={row.eventsReceived.toLocaleString()} />
            <Metric label="Consecutive failures" value={String(row.consecutiveFailures)} />
            <Metric label="Next scheduled run" value={formatDate(row.nextScheduledRun)} />
            <Metric label="Last checkpoint" value={row.lastCursor || 'none'} />
          </dl>
        </section>

        <section className="panel connector-status-card">
          <div className="panel-heading"><h2>Configuration</h2></div>
          <dl>
            <Metric label="Source" value={`${row.source} (${row.sourceType})`} />
            <Metric label="Parser" value={row.parserOverride || 'automatic'} />
            {row.connectorType === 'http_pull' ? (
              <>
                <Metric label="Endpoint" value={row.baseUrl || 'not set'} />
                <Metric label="Request" value={`${row.httpMethod} · ${row.timeoutMs}ms timeout`} />
                <Metric
                  label="Authentication"
                  value={row.authenticationType === 'none' ? 'none' : `${row.authenticationType} · ${row.credentialConfigured ? 'reference configured' : 'missing'}`}
                />
                <Metric label="Events path" value={row.eventsPath || '$'} />
                <Metric label="Pagination" value={row.paginationType} />
                <Metric label="Limits" value={`${row.maxEventsPerRun} events · ${row.maxPagesPerRun} pages`} />
              </>
            ) : (
              <>
                <Metric label="Webhook URL" value={row.webhookUrl || 'not available'} />
                <Metric label="Signature" value={row.webhookSignatureHeader || 'connector key only'} />
                <Metric label="IP allowlist" value={row.ipAllowlist.length ? row.ipAllowlist.join(', ') : 'any sender IP'} />
              </>
            )}
          </dl>
        </section>
      </div>

      <section className="panel connector-actions-panel">
        <div className="panel-heading"><h2>Controls</h2></div>
        <div className="connector-test-actions">
          {row.connectorType === 'http_pull' && <button disabled={action.isPending} onClick={() => action.mutate('test')}>Test connection</button>}
          {row.connectorType === 'http_pull' && <button disabled={action.isPending || !row.enabled} onClick={() => action.mutate('run')}>Run now</button>}
          <button className="secondary" disabled={action.isPending} onClick={() => action.mutate(row.enabled ? 'disable' : 'enable')}>{row.enabled ? 'Disable' : 'Enable'}</button>
          {row.connectorType === 'webhook' && <button className="secondary" disabled={action.isPending} onClick={() => action.mutate('rotate-key')}>Rotate webhook key</button>}
          <button className="connector-danger-button" disabled={action.isPending} onClick={() => window.confirm(`Delete "${row.name}" and its run history?`) && action.mutate('delete')}>Delete connector</button>
        </div>
      </section>

      <section className="panel chart-panel">
        <div className="panel-heading"><div><p className="eyebrow">Safe errors and checkpoints</p><h2>Run history</h2></div></div>
        {runs.isLoading && <LoadingState label="Loading run history…" />}
        {runs.error && <ErrorState error={runs.error} />}
        {runs.data?.length === 0 && <div className="empty">This connector has not run yet.</div>}
        {runs.data && runs.data.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Started</th><th>Trigger</th><th>Status</th><th>Fetched / published</th><th>Requests</th><th>HTTP</th><th>Duration</th><th>Result</th></tr></thead>
              <tbody>
                {runs.data.map((run) => (
                  <tr key={run.id}>
                    <td>{formatDate(run.startedAt)}</td>
                    <td>{run.triggerType}</td>
                    <td><span className={`severity ${run.status === 'success' ? 'info' : run.status === 'partial' ? 'medium' : run.status === 'failed' ? 'critical' : 'low'}`}>{run.status}</span></td>
                    <td>{run.eventsFetched} / {run.eventsPublished}</td>
                    <td>{run.requestCount}</td>
                    <td>{run.responseStatus ?? '—'}</td>
                    <td>{run.durationMs === null ? 'running' : `${run.durationMs}ms`}</td>
                    <td>{run.errorCode ? <><strong>{run.errorCode}</strong><small>{run.errorMessage}</small></> : 'Completed'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

function Metric({ label, value }: { label: string; value: string }) {
  return <div><dt>{label}</dt><dd>{value}</dd></div>;
}

function formatDate(value: string | null): string {
  return value ? new Date(value).toLocaleString() : 'never';
}
