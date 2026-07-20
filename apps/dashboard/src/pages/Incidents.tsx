import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { apiV2 } from '../lib/apiClient';
import type { IncidentV2 } from '../types-v2';
import { EmptyState, ErrorState, LoadingState } from '../components/StateViews';

export function IncidentsPage() {
  const { data, error, isLoading } = useQuery({
    queryKey: ['incidents'],
    queryFn: () => apiV2<IncidentV2[]>('/api/v2/incidents?limit=200'),
    refetchInterval: 15_000
  });

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">Incident management</p>
          <h1>Incidents</h1>
          <p className="page-description">Track investigations, ownership, and response progress from detection to closure.</p>
        </div>
      </div>

      {isLoading && <LoadingState label="Loading incidents…" />}
      {error && <ErrorState error={error} />}
      {data && data.length === 0 && <EmptyState label="No incidents yet." />}

      {data && data.length > 0 && (
        <div className="table-wrap panel">
          <table>
            <thead>
              <tr>
                <th>Title</th>
                <th>Priority</th>
                <th>Status</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {data.map((incident) => (
                <tr key={incident.id}>
                  <td>
                    <Link to={`/incidents/${incident.id}`}>{incident.title}</Link>
                  </td>
                  <td>
                    <span className={`severity ${incident.priority}`}>{incident.priority}</span>
                  </td>
                  <td>{incident.status}</td>
                  <td>{new Date(incident.createdAt).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
