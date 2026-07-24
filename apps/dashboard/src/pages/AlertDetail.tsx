import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { apiV2 } from '../lib/apiClient';
import type { AlertDetailV2, AlertStatus } from '../types-v2';
import { ErrorState, LoadingState } from '../components/StateViews';

const STATUS_OPTIONS: AlertStatus[] = [
  'open',
  'acknowledged',
  'investigating',
  'contained',
  'resolved',
  'false_positive',
  'closed',
  'reopened'
];
const FEEDBACK_OPTIONS = ['true_positive', 'false_positive', 'expected_activity', 'duplicate', 'needs_more_data'];

export function AlertDetailPage() {
  const { id } = useParams<{ id: string }>();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [comment, setComment] = useState('');

  const { data: alert, error, isLoading } = useQuery({
    queryKey: ['alert', id],
    queryFn: () => apiV2<AlertDetailV2>(`/api/v2/alerts/${id}`),
    enabled: Boolean(id)
  });

  const invalidate = () => queryClient.invalidateQueries({ queryKey: ['alert', id] });

  const statusMutation = useMutation({
    mutationFn: (status: AlertStatus) => apiV2(`/api/v2/alerts/${id}/status`, { method: 'PATCH', body: JSON.stringify({ status }) }),
    onSuccess: invalidate
  });

  const feedbackMutation = useMutation({
    mutationFn: (feedbackType: string) =>
      apiV2(`/api/v2/alerts/${id}/feedback`, { method: 'POST', body: JSON.stringify({ feedbackType }) }),
    onSuccess: invalidate
  });

  const commentMutation = useMutation({
    mutationFn: (body: string) => apiV2(`/api/v2/alerts/${id}/comments`, { method: 'POST', body: JSON.stringify({ body }) }),
    onSuccess: () => {
      setComment('');
      invalidate();
    }
  });

  const createIncidentMutation = useMutation({
    mutationFn: () =>
      apiV2<{ id: string }>('/api/v2/incidents', {
        method: 'POST',
        body: JSON.stringify({ title: alert?.title, priority: alert?.severity, alertIds: [id] })
      }),
    onSuccess: (incident) => navigate(`/incidents/${incident.id}`)
  });

  if (isLoading) return <LoadingState label="Loading alert…" />;
  if (error) return <ErrorState error={error} />;
  if (!alert) return null;
  const evidenceDocument = alert.events[0]?.document as
    | {
        access?: { channel?: string; networkType?: string; provider?: string | null };
        client?: { type?: string; name?: string | null };
        attack?: { method?: string | null; technique?: string | null; initialAccess?: string; confidence?: number; evidence?: string[] };
        network?: { sourceIp?: string | null };
        geo?: { country?: string | null; region?: string | null; city?: string | null };
        http?: { userAgent?: string | null };
        rawMessage?: string | null;
      }
    | undefined;

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">Alert</p>
          <h1>{alert.title}</h1>
        </div>
        <div className="top-actions">
          <select
            value={alert.status}
            onChange={(event) => statusMutation.mutate(event.target.value as AlertStatus)}
            disabled={statusMutation.isPending}
          >
            {STATUS_OPTIONS.map((option) => (
              <option key={option} value={option}>
                {option}
              </option>
            ))}
          </select>
          <button onClick={() => createIncidentMutation.mutate()} disabled={createIncidentMutation.isPending}>
            Create incident
          </button>
        </div>
      </div>

      <div className="metric-grid">
        <div className="metric">
          <p>Severity</p>
          <strong>
            <span className={`severity ${alert.severity}`}>{alert.severity}</span>
          </strong>
        </div>
        <div className="metric">
          <p>Risk score</p>
          <strong>{alert.riskScore}</strong>
        </div>
        <div className="metric">
          <p>Confidence</p>
          <strong>{alert.confidence}%</strong>
        </div>
        <div className="metric">
          <p>Related events</p>
          <strong>{alert.eventCount}</strong>
        </div>
      </div>

      <section className="panel chart-panel">
        <div className="panel-heading">
          <h2>Explanation</h2>
        </div>
        <div style={{ padding: 18 }}>
          <p className="summary">{alert.explanation}</p>
          <div className="tags" style={{ marginTop: 12 }}>
            {alert.mitreTactics.map((t) => (
              <span key={t}>{t}</span>
            ))}
            {alert.mitreTechniques.map((t) => (
              <span key={t}>{t}</span>
            ))}
          </div>
          {alert.recommendedActions.length > 0 && (
            <>
              <h3>Recommended actions</h3>
              <ul className="recommendations">
                {alert.recommendedActions.map((action, index) => (
                  <li key={index}>{action}</li>
                ))}
              </ul>
            </>
          )}
        </div>
      </section>

      <section className="panel chart-panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">Evidence-based classification</p>
            <h2>Attack access analysis</h2>
          </div>
          {evidenceDocument?.attack?.confidence !== undefined && (
            <span className="count-pill">{evidenceDocument.attack.confidence}% confidence</span>
          )}
        </div>
        <div style={{ padding: 18 }}>
          {!evidenceDocument ? (
            <div className="empty">No related event document is available for this alert.</div>
          ) : (
            <>
              <div className="metric-grid">
                <div className="metric">
                  <p>Attack method</p>
                  <strong>{evidenceDocument.attack?.method?.replace(/-/g, ' ') ?? 'Unknown'}</strong>
                </div>
                <div className="metric">
                  <p>Technique</p>
                  <strong>{evidenceDocument.attack?.technique?.replace(/-/g, ' ') ?? 'Unknown'}</strong>
                </div>
                <div className="metric">
                  <p>Access channel</p>
                  <strong>{evidenceDocument.access?.channel?.replace(/-/g, ' ') ?? 'Unknown'}</strong>
                </div>
                <div className="metric">
                  <p>Initial access</p>
                  <strong>{evidenceDocument.attack?.initialAccess?.replace(/-/g, ' ') ?? 'Unknown'}</strong>
                </div>
              </div>
              <div className="two-column" style={{ marginTop: 14 }}>
                <div>
                  <h3>Network and client</h3>
                  <p className="summary">
                    Source: <span className="mono">{evidenceDocument.network?.sourceIp ?? 'unknown'}</span>
                    <br />
                    Location:{' '}
                    {[evidenceDocument.geo?.city, evidenceDocument.geo?.region, evidenceDocument.geo?.country].filter(Boolean).join(', ') ||
                      'unknown'}
                    <br />
                    Network: {evidenceDocument.access?.networkType ?? 'unknown'}
                    {evidenceDocument.access?.provider ? ` (${evidenceDocument.access.provider})` : ''}
                    <br />
                    Client: {evidenceDocument.client?.name ?? evidenceDocument.client?.type ?? 'unknown'}
                    <br />
                    User agent: <span className="mono">{evidenceDocument.http?.userAgent ?? 'not provided'}</span>
                  </p>
                </div>
                <div>
                  <h3>Evidence</h3>
                  <ul className="recommendations">
                    {(evidenceDocument.attack?.evidence ?? []).map((item, index) => (
                      <li key={index}>{item}</li>
                    ))}
                  </ul>
                </div>
              </div>
              {evidenceDocument.rawMessage && (
                <>
                  <h3>Sanitized raw log</h3>
                  <pre className="raw-evidence">{evidenceDocument.rawMessage}</pre>
                </>
              )}
            </>
          )}
        </div>
      </section>

      <div className="two-column">
        <section className="panel">
          <div className="panel-heading">
            <h2>Analyst feedback</h2>
          </div>
          <div style={{ padding: 18 }}>
            <div className="attack-buttons">
              {FEEDBACK_OPTIONS.map((option) => (
                <button
                  key={option}
                  className="attack"
                  onClick={() => feedbackMutation.mutate(option)}
                  disabled={feedbackMutation.isPending}
                >
                  {option.replace(/_/g, ' ')}
                </button>
              ))}
            </div>
            {alert.feedback.length > 0 && (
              <div style={{ marginTop: 16 }}>
                {alert.feedback.map((fb) => (
                  <div key={fb.id} className="alert-card">
                    <strong>{fb.feedbackType.replace(/_/g, ' ')}</strong>
                    {fb.reason && <p>{fb.reason}</p>}
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>

        <section className="panel">
          <div className="panel-heading">
            <h2>Status history</h2>
          </div>
          <div style={{ padding: 18 }}>
            {alert.statusHistory.length === 0 && <div className="empty">No transitions yet.</div>}
            {alert.statusHistory.map((entry) => (
              <div key={entry.id} className="alert-card">
                <div className="alert-top">
                  <span>
                    {entry.fromStatus ?? 'created'} → {entry.toStatus}
                  </span>
                  <span>{new Date(entry.createdAt).toLocaleString()}</span>
                </div>
                {entry.reason && <p>{entry.reason}</p>}
              </div>
            ))}
          </div>
        </section>
      </div>

      <section className="panel">
        <div className="panel-heading">
          <h2>Comments</h2>
        </div>
        <div style={{ padding: 18 }}>
          {alert.comments.map((c) => (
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
        <Link to="/alerts">← Back to alert queue</Link>
      </p>
    </>
  );
}
