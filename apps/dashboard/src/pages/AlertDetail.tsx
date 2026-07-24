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

function unique(values: Array<string | null | undefined>): string[] {
  return [...new Set(values.filter((value): value is string => Boolean(value)))];
}

function locationOf(event: AlertDetailV2['events'][number]): string | undefined {
  const geo = event.document?.geo;
  const parts = unique([geo?.city, geo?.region, geo?.country]);
  if (parts.length === 0) return undefined;
  return `${parts.join(', ')}${geo?.accuracyRadiusKm ? ` (approximately ±${Math.round(geo.accuracyRadiusKm)} km)` : ''}`;
}

function connectionLabel(value: string | null | undefined): string {
  if (!value || value === 'unknown') return 'Not established by telemetry';
  return value.replace(/_/g, ' ');
}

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

  const actors = unique(alert.events.map((event) => event.userName ?? event.document?.user?.name));
  const sourceIps = unique(alert.events.map((event) => event.sourceIp));
  const locations = unique(alert.events.map(locationOf));
  const connectionTypes = unique(alert.events.map((event) => event.document?.network?.connectionType));
  const targets = unique(
    alert.events.flatMap((event) => [
      event.document?.host?.businessService,
      event.hostName,
      event.document?.http?.path,
      event.destinationIp
    ])
  );
  const attackActions = unique(
    alert.events.flatMap((event) => [
      event.eventAction,
      event.document?.http?.method && event.document?.http?.path
        ? `${event.document.http.method} ${event.document.http.path}`
        : undefined,
      event.document?.process?.commandLine
    ])
  );
  const threatMatches = unique(alert.events.flatMap((event) => event.document?.threat?.matches ?? []));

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
            <p className="eyebrow">Evidence-backed investigation</p>
            <h2>Attack context</h2>
          </div>
        </div>
        <div className="investigation-grid">
          <div>
            <h3>Who initiated it</h3>
            <p>{actors.length ? actors.join(', ') : 'No authenticated user or client identity was recorded.'}</p>
            <small>Source IP: {sourceIps.length ? sourceIps.join(', ') : 'not recorded'}</small>
          </div>
          <div>
            <h3>Origin and network</h3>
            <p>{locations.length ? locations.join(' · ') : 'Geographic location was not available.'}</p>
            <small>
              Connection: {connectionTypes.length ? connectionTypes.map(connectionLabel).join(', ') : 'not established by telemetry'}
            </small>
          </div>
          <div>
            <h3>Targeted resources</h3>
            <p>{targets.length ? targets.join(', ') : 'No target resource was recorded.'}</p>
            <small>{alert.destinationIp ? `Destination IP: ${alert.destinationIp}` : 'No destination IP recorded'}</small>
          </div>
          <div>
            <h3>How it was performed</h3>
            <p>{attackActions.length ? attackActions.join(' · ') : alert.explanation}</p>
            <small>
              Pattern: {alert.title}
              {alert.mitreTechniques.length ? ` · MITRE ${alert.mitreTechniques.join(', ')}` : ''}
            </small>
          </div>
          <div>
            <h3>Threat intelligence</h3>
            <p>{threatMatches.length ? threatMatches.join(', ') : 'No threat-intelligence match was recorded.'}</p>
            <small>Absence of a match does not establish that an address is benign.</small>
          </div>
          <div>
            <h3>Potential impact</h3>
            <p>Severity {alert.severity}, risk score {alert.riskScore}, based on {alert.eventCount} related event{alert.eventCount === 1 ? '' : 's'}.</p>
            <small>Telemetry does not by itself confirm compromise or data loss; validate the affected resources below.</small>
          </div>
        </div>
      </section>

      <section className="panel chart-panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">Chronological evidence</p>
            <h2>Attacker activity timeline</h2>
          </div>
          <span className="count-pill">{alert.events.length}</span>
        </div>
        {alert.events.length === 0 ? (
          <div className="empty">No related event records are available.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Actor / source</th>
                  <th>Action</th>
                  <th>Target</th>
                  <th>Outcome</th>
                  <th>Evidence</th>
                </tr>
              </thead>
              <tbody>
                {alert.events.map((event) => (
                  <tr key={event.eventId}>
                    <td className="mono">{new Date(event.timestamp).toLocaleString()}</td>
                    <td>
                      <strong>{event.userName ?? event.sourceIp ?? 'Unknown actor'}</strong>
                      {event.userName && event.sourceIp && <small className="mono">{event.sourceIp}</small>}
                    </td>
                    <td>{event.eventAction ?? event.httpMethod ?? event.eventType ?? 'not recorded'}</td>
                    <td>{event.document?.http?.path ?? event.hostName ?? event.destinationIp ?? event.source}</td>
                    <td>{event.eventOutcome ?? 'unknown'}</td>
                    <td className="message-cell">{event.message ?? 'No message recorded'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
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
