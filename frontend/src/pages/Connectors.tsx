import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router';
import { apiV2 } from '../lib/apiClient';
import type { ConnectorV2 } from '../types-v2';
import { EmptyState, ErrorState, LoadingState } from '../components/StateViews';

const STATUS_CLASS: Record<string, string> = {
  healthy: 'info',
  degraded: 'medium',
  failing: 'critical',
  disabled: 'low',
  never_run: 'low'
};

export function ConnectorsPage() {
  const queryClient = useQueryClient();
  const connectors = useQuery({
    queryKey: ['connectors'],
    queryFn: () => apiV2<ConnectorV2[]>('/api/v2/connectors'),
    refetchInterval: 15_000
  });
  const action = useMutation({
    mutationFn: ({ connector, operation }: { connector: ConnectorV2; operation: 'test' | 'run' | 'enable' | 'disable' | 'delete' }) => {
      if (operation === 'delete') return apiV2<void>(`/api/v2/connectors/${connector.id}`, { method: 'DELETE' });
      return apiV2(`/api/v2/connectors/${connector.id}/${operation}`, { method: 'POST' });
    },
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ['connectors'] })
  });

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">External ingestion</p>
          <h1>Connectors</h1>
          <p className="page-description">Collect security events from REST APIs and authenticated webhooks without changing the SIEM pipeline.</p>
        </div>
        <div className="top-actions"><Link className="button-link" to="/connectors/new">Add connector</Link></div>
      </div>

      {action.error && <ErrorState error={action.error} />}
      {connectors.isLoading && <LoadingState label="Loading connectors…" />}
      {connectors.error && <ErrorState error={connectors.error} />}
      {connectors.data?.length === 0 && (
        <section className="panel connector-empty">
          <EmptyState label="No connectors yet. Add an HTTP Pull or Webhook connector to begin." />
          <div className="empty-action"><Link className="button-link" to="/connectors/new">Create first connector</Link></div>
        </section>
      )}

      {connectors.data && connectors.data.length > 0 && (
        <div className="table-wrap panel">
          <table>
            <thead>
              <tr>
                <th>Name</th><th>Type / source</th><th>Status</th><th>Last success</th>
                <th>Last event</th><th>Events</th><th>Failures</th><th>Next run</th><th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {connectors.data.map((connector) => (
                <tr key={connector.id}>
                  <td><Link to={`/connectors/${connector.id}`}><strong>{connector.name}</strong><small>{connector.description || connector.id}</small></Link></td>
                  <td>{connector.connectorType === 'http_pull' ? 'HTTP Pull' : 'Webhook'}<small>{connector.source}</small></td>
                  <td><span className={`severity ${STATUS_CLASS[connector.status] ?? 'low'}`}>{connector.status.replace('_', ' ')}</span><small>{connector.enabled ? 'enabled' : 'disabled'}</small></td>
                  <td>{formatDate(connector.lastSuccessAt)}</td>
                  <td>{formatDate(connector.lastEventAt)}</td>
                  <td>{connector.eventsReceived.toLocaleString()}</td>
                  <td>{connector.consecutiveFailures}</td>
                  <td>{formatDate(connector.nextScheduledRun)}</td>
                  <td>
                    <div className="connector-row-actions">
                      <Link to={`/connectors/${connector.id}`}>View</Link>
                      <Link to={`/connectors/${connector.id}/edit`}>Edit</Link>
                      {connector.connectorType === 'http_pull' && (
                        <>
                          <button className="secondary" disabled={action.isPending} onClick={() => action.mutate({ connector, operation: 'test' })}>Test</button>
                          <button className="secondary" disabled={action.isPending || !connector.enabled} onClick={() => action.mutate({ connector, operation: 'run' })}>Run now</button>
                        </>
                      )}
                      <button className="secondary" disabled={action.isPending} onClick={() => action.mutate({ connector, operation: connector.enabled ? 'disable' : 'enable' })}>
                        {connector.enabled ? 'Disable' : 'Enable'}
                      </button>
                      <button
                        className="secondary danger"
                        disabled={action.isPending}
                        onClick={() => {
                          if (window.confirm(`Delete connector "${connector.name}" and its run history?`)) action.mutate({ connector, operation: 'delete' });
                        }}
                      >
                        Delete
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

function formatDate(value: string | null): string {
  return value ? new Date(value).toLocaleString() : 'never';
}
