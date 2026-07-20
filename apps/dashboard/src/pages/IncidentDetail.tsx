import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useParams } from 'react-router-dom';
import { API_URL, apiV2, getAccessToken } from '../lib/apiClient';
import type { IncidentDetailV2, IncidentStatus } from '../types-v2';
import { ErrorState, LoadingState } from '../components/StateViews';

const STATUS_OPTIONS: IncidentStatus[] = ['new', 'triaged', 'investigating', 'contained', 'recovering', 'resolved', 'closed'];

export function IncidentDetailPage() {
  const { id } = useParams<{ id: string }>();
  const queryClient = useQueryClient();
  const [comment, setComment] = useState('');
  const [reportBusy, setReportBusy] = useState<'html' | 'pdf' | null>(null);
  const [reportError, setReportError] = useState('');

  const { data: incident, error, isLoading } = useQuery({
    queryKey: ['incident', id],
    queryFn: () => apiV2<IncidentDetailV2>(`/api/v2/incidents/${id}`),
    enabled: Boolean(id)
  });

  const invalidate = () => queryClient.invalidateQueries({ queryKey: ['incident', id] });

  const statusMutation = useMutation({
    mutationFn: (status: IncidentStatus) =>
      apiV2(`/api/v2/incidents/${id}`, { method: 'PATCH', body: JSON.stringify({ status }) }),
    onSuccess: invalidate
  });

  const commentMutation = useMutation({
    mutationFn: (body: string) => apiV2(`/api/v2/incidents/${id}/comments`, { method: 'POST', body: JSON.stringify({ body }) }),
    onSuccess: () => {
      setComment('');
      invalidate();
    }
  });

  async function downloadReport(format: 'html' | 'pdf') {
    setReportBusy(format);
    setReportError('');
    try {
      const reportRow = await apiV2<{ id: string }>(`/api/v2/incidents/${id}/report`, {
        method: 'POST',
        body: JSON.stringify({ format })
      });
      const response = await fetch(`${API_URL}/api/v2/reports/${reportRow.id}/download`, {
        headers: { authorization: `Bearer ${getAccessToken() ?? ''}` }
      });
      if (!response.ok) throw new Error(`Report download failed: ${response.status}`);
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `incident-${id}-${Date.now()}.${format}`;
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setReportError(err instanceof Error ? err.message : 'Unable to generate report');
    } finally {
      setReportBusy(null);
    }
  }

  if (isLoading) return <LoadingState label="Loading incident…" />;
  if (error) return <ErrorState error={error} />;
  if (!incident) return null;

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">Incident</p>
          <h1>{incident.title}</h1>
        </div>
        <div className="top-actions">
          <select
            value={incident.status}
            onChange={(event) => statusMutation.mutate(event.target.value as IncidentStatus)}
            disabled={statusMutation.isPending}
          >
            {STATUS_OPTIONS.map((option) => (
              <option key={option} value={option}>
                {option}
              </option>
            ))}
          </select>
          <button className="secondary" onClick={() => downloadReport('html')} disabled={reportBusy !== null}>
            {reportBusy === 'html' ? 'Building…' : 'Report (HTML)'}
          </button>
          <button className="secondary" onClick={() => downloadReport('pdf')} disabled={reportBusy !== null}>
            {reportBusy === 'pdf' ? 'Building…' : 'Report (PDF)'}
          </button>
        </div>
      </div>

      {reportError && <div className="error-banner">{reportError}</div>}

      <div className="metric-grid">
        <div className="metric">
          <p>Priority</p>
          <strong>
            <span className={`severity ${incident.priority}`}>{incident.priority}</span>
          </strong>
        </div>
        <div className="metric">
          <p>Linked alerts</p>
          <strong>{incident.alertLinks.length}</strong>
        </div>
        <div className="metric">
          <p>Evidence items</p>
          <strong>{incident.evidence.length}</strong>
        </div>
        <div className="metric">
          <p>Closed at</p>
          <strong style={{ fontSize: 16 }}>{incident.closedAt ? new Date(incident.closedAt).toLocaleString() : '—'}</strong>
        </div>
      </div>

      <section className="panel chart-panel">
        <div className="panel-heading">
          <h2>Linked alerts</h2>
        </div>
        <div style={{ padding: 18 }}>
          {incident.alertLinks.length === 0 && <div className="empty">No alerts linked yet.</div>}
          {incident.alertLinks.map((link) => (
            <p key={link.id}>
              <Link to={`/alerts/${link.alertId}`}>{link.alertId}</Link>
            </p>
          ))}
        </div>
      </section>

      <section className="panel">
        <div className="panel-heading">
          <h2>Comments</h2>
        </div>
        <div style={{ padding: 18 }}>
          {incident.comments.map((c) => (
            <div key={c.id} className="alert-card">
              <p>{c.body}</p>
              <span>{new Date(c.createdAt).toLocaleString()}</span>
            </div>
          ))}
          <form
            onSubmit={(event) => {
              event.preventDefault();
              if (comment.trim()) commentMutation.mutate(comment.trim());
            }}
            style={{ display: 'flex', gap: 10, marginTop: 12 }}
          >
            <input
              value={comment}
              onChange={(event) => setComment(event.target.value)}
              placeholder="Add a comment…"
              style={{ flex: 1 }}
            />
            <button type="submit" disabled={commentMutation.isPending}>
              Post
            </button>
          </form>
        </div>
      </section>

      <p className="muted" style={{ marginTop: 16 }}>
        <Link to="/incidents">← Back to incidents</Link>
      </p>
    </>
  );
}
