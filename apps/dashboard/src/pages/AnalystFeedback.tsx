import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { ApiError, apiV2 } from '../lib/apiClient';
import type { FeedbackHistoryEntry, FeedbackType, TuningRecommendationEntry } from '../types-v2';
import { EmptyState, ErrorState, LoadingState, PermissionDeniedState } from '../components/StateViews';

const FEEDBACK_LABELS: Record<FeedbackType, string> = {
  true_positive: 'True positive',
  false_positive: 'False positive',
  expected_activity: 'Expected activity',
  duplicate: 'Duplicate',
  needs_more_data: 'Needs more data'
};

export function AnalystFeedbackPage() {
  const [feedbackType, setFeedbackType] = useState<'all' | FeedbackType>('all');
  const queryClient = useQueryClient();

  const feedbackQuery = useQuery({
    queryKey: ['feedback', feedbackType],
    queryFn: () =>
      apiV2<FeedbackHistoryEntry[]>(`/api/v2/feedback?limit=300${feedbackType !== 'all' ? `&feedbackType=${feedbackType}` : ''}`),
    refetchInterval: 30_000
  });

  const recommendationsQuery = useQuery({
    queryKey: ['tuning-recommendations'],
    queryFn: () => apiV2<TuningRecommendationEntry[]>('/api/v2/tuning-recommendations'),
    refetchInterval: 30_000
  });

  const reviewMutation = useMutation({
    mutationFn: ({ id, status }: { id: string; status: 'approved' | 'rejected' }) =>
      apiV2(`/api/v2/tuning-recommendations/${id}`, { method: 'PATCH', body: JSON.stringify({ status }) }),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ['tuning-recommendations'] })
  });

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">Detection tuning</p>
          <h1>Analyst feedback</h1>
          <p className="page-description">Turn investigation outcomes into more accurate, lower-noise detections.</p>
        </div>
        <div className="top-actions">
          <select value={feedbackType} onChange={(event) => setFeedbackType(event.target.value as typeof feedbackType)}>
            <option value="all">All feedback types</option>
            {Object.entries(FEEDBACK_LABELS).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
        </div>
      </div>

      <section className="panel chart-panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">From tuning-triggering feedback</p>
            <h2>Tuning recommendations</h2>
          </div>
          <span className="count-pill">{recommendationsQuery.data?.length ?? 0}</span>
        </div>

        {recommendationsQuery.isLoading && <LoadingState label="Loading recommendations…" />}
        {recommendationsQuery.error instanceof ApiError && recommendationsQuery.error.status === 403 && <PermissionDeniedState />}
        {recommendationsQuery.error && !(recommendationsQuery.error instanceof ApiError && recommendationsQuery.error.status === 403) && (
          <ErrorState error={recommendationsQuery.error} />
        )}
        {reviewMutation.error && <div className="error-banner">{(reviewMutation.error as Error).message}</div>}
        {recommendationsQuery.data && recommendationsQuery.data.length === 0 && (
          <EmptyState label="No tuning recommendations yet — these appear automatically when repeated false-positive/duplicate feedback is submitted on a rule." />
        )}

        {recommendationsQuery.data && recommendationsQuery.data.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Rule</th>
                  <th>Recommendation</th>
                  <th>Status</th>
                  <th>Reviewed by</th>
                  <th>When</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {recommendationsQuery.data.map((rec) => (
                  <tr key={rec.id}>
                    <td>
                      <Link to={`/rules/${rec.ruleId}`}>{rec.ruleKey}</Link>
                      <small>{rec.ruleName}</small>
                    </td>
                    <td className="message-cell">
                      <strong>{rec.recommendationType}</strong>
                      <small>{rec.rationale}</small>
                    </td>
                    <td>{rec.status}</td>
                    <td>{rec.reviewerEmail ?? '—'}</td>
                    <td>{new Date(rec.createdAt).toLocaleString()}</td>
                    <td>
                      {rec.status === 'pending' && (
                        <div style={{ display: 'flex', gap: 6 }}>
                          <button
                            className="secondary"
                            style={{ fontSize: 11, padding: '6px 9px' }}
                            disabled={reviewMutation.isPending}
                            onClick={() => reviewMutation.mutate({ id: rec.id, status: 'approved' })}
                          >
                            Approve
                          </button>
                          <button
                            className="secondary"
                            style={{ fontSize: 11, padding: '6px 9px' }}
                            disabled={reviewMutation.isPending}
                            onClick={() => reviewMutation.mutate({ id: rec.id, status: 'rejected' })}
                          >
                            Reject
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="panel chart-panel" style={{ marginTop: 16 }}>
        <div className="panel-heading">
          <div>
            <p className="eyebrow">Every feedback submission, tenant-wide</p>
            <h2>Feedback history</h2>
          </div>
          <span className="count-pill">{feedbackQuery.data?.length ?? 0}</span>
        </div>

        {feedbackQuery.isLoading && <LoadingState label="Loading feedback…" />}
        {feedbackQuery.error instanceof ApiError && feedbackQuery.error.status === 403 && <PermissionDeniedState />}
        {feedbackQuery.error && !(feedbackQuery.error instanceof ApiError && feedbackQuery.error.status === 403) && (
          <ErrorState error={feedbackQuery.error} />
        )}
        {feedbackQuery.data && feedbackQuery.data.length === 0 && <EmptyState label="No feedback submitted yet." />}

        {feedbackQuery.data && feedbackQuery.data.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Alert</th>
                  <th>Rule</th>
                  <th>Feedback</th>
                  <th>Analyst</th>
                  <th>When</th>
                </tr>
              </thead>
              <tbody>
                {feedbackQuery.data.map((entry) => (
                  <tr key={entry.id}>
                    <td>
                      <Link to={`/alerts/${entry.alertId}`}>{entry.alertTitle}</Link>
                      <small className={`severity ${entry.alertSeverity}`}>{entry.alertSeverity}</small>
                    </td>
                    <td>
                      <Link to={`/rules/${entry.ruleId}`}>{entry.ruleKey}</Link>
                    </td>
                    <td>
                      <strong>{FEEDBACK_LABELS[entry.feedbackType]}</strong>
                      {entry.reason && <small>{entry.reason}</small>}
                    </td>
                    <td>{entry.analystEmail ?? '—'}</td>
                    <td>{new Date(entry.createdAt).toLocaleString()}</td>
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
