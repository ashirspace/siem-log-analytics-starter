import { useQuery } from '@tanstack/react-query';
import { apiV2 } from '../lib/apiClient';
import type { SourceV2 } from '../types-v2';
import { EmptyState, ErrorState, LoadingState } from '../components/StateViews';

export function SourcesPage() {
  const { data, error, isLoading } = useQuery({
    queryKey: ['sources'],
    queryFn: () => apiV2<SourceV2[]>('/api/v2/sources'),
    refetchInterval: 30_000
  });

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">Ingestion health</p>
          <h1>Sources</h1>
          <p className="page-description">Confirm that every connected system is reporting fresh, usable data.</p>
        </div>
      </div>

      {isLoading && <LoadingState label="Loading sources…" />}
      {error && <ErrorState error={error} />}
      {data && data.length === 0 && <EmptyState label="No sources have sent data yet." />}

      {data && data.length > 0 && (
        <div className="table-wrap panel">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Type</th>
                <th>Integration</th>
                <th>Last event</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {data.map((source) => (
                <tr key={source.id}>
                  <td>{source.name}</td>
                  <td>{source.sourceType}</td>
                  <td>{source.integration ?? '—'}</td>
                  <td>{source.lastEventAt ? new Date(source.lastEventAt).toLocaleString() : 'never'}</td>
                  <td>
                    <span className={`severity ${source.silent ? 'high' : 'info'}`}>{source.silent ? 'silent' : 'active'}</span>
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
