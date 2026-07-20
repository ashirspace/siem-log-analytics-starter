import { useQuery } from '@tanstack/react-query';
import { apiV2 } from '../lib/apiClient';
import type { AuditLogEntry } from '../types-v2';
import { EmptyState, ErrorState, LoadingState, PermissionDeniedState } from '../components/StateViews';
import { ApiError } from '../lib/apiClient';

export function AuditTrailPage() {
  const { data, error, isLoading } = useQuery({
    queryKey: ['audit'],
    queryFn: () => apiV2<AuditLogEntry[]>('/api/v2/audit?limit=200'),
    refetchInterval: 20_000
  });

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">Compliance</p>
          <h1>Audit trail</h1>
          <p className="page-description">Review a reliable history of security and administrative activity.</p>
        </div>
      </div>

      {isLoading && <LoadingState label="Loading audit trail…" />}
      {error instanceof ApiError && error.status === 403 && <PermissionDeniedState />}
      {error && !(error instanceof ApiError && error.status === 403) && <ErrorState error={error} />}
      {data && data.length === 0 && <EmptyState label="No audit events recorded yet." />}

      {data && data.length > 0 && (
        <div className="table-wrap panel">
          <table>
            <thead>
              <tr>
                <th>Action</th>
                <th>Target</th>
                <th>Actor</th>
                <th>When</th>
              </tr>
            </thead>
            <tbody>
              {data.map((entry) => (
                <tr key={entry.id}>
                  <td className="mono">{entry.action}</td>
                  <td>
                    {entry.targetType ?? '—'}
                    {entry.targetId && <small>{entry.targetId}</small>}
                  </td>
                  <td>
                    {entry.actorType}
                    {entry.actorId && <small>{entry.actorId}</small>}
                  </td>
                  <td>{new Date(entry.createdAt).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
