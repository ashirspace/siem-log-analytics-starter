import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useParams } from 'react-router-dom';
import { ApiError, apiV2 } from '../lib/apiClient';
import type { RuleEditableFields, RuleV2, RuleVersionEntry, SeverityV2 } from '../types-v2';
import { ErrorState, LoadingState } from '../components/StateViews';

interface RuleDetailResponse extends RuleV2 {
  feedback: Array<{ id: string; feedbackType: string; createdAt: string }>;
  tuningRecommendations: Array<{ id: string; recommendationType: string; rationale: string; status: string }>;
}

const SEVERITIES: SeverityV2[] = ['informational', 'low', 'medium', 'high', 'critical'];

export function RuleDetailPage() {
  const { id } = useParams<{ id: string }>();
  const queryClient = useQueryClient();

  const { data: rule, error, isLoading } = useQuery({
    queryKey: ['rule', id],
    queryFn: () => apiV2<RuleDetailResponse>(`/api/v2/rules/${id}`),
    enabled: Boolean(id)
  });

  const versionsQuery = useQuery({
    queryKey: ['rule-versions', id],
    queryFn: () => apiV2<RuleVersionEntry[]>(`/api/v2/rules/${id}/versions`),
    enabled: Boolean(id)
  });

  const [form, setForm] = useState<RuleEditableFields>({});

  useEffect(() => {
    if (!rule) return;
    setForm({
      enabled: rule.enabled,
      severity: rule.severity,
      confidence: rule.confidence,
      suppressionWindowSeconds: rule.suppressionWindowSeconds,
      description: rule.description,
      falsePositiveGuidance: rule.falsePositiveGuidance ?? '',
      recommendedAction: rule.recommendedAction ?? ''
    });
  }, [rule]);

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ['rule', id] });
    void queryClient.invalidateQueries({ queryKey: ['rule-versions', id] });
  };

  const proposeMutation = useMutation({
    mutationFn: (changes: RuleEditableFields) =>
      apiV2(`/api/v2/rules/${id}/versions`, { method: 'POST', body: JSON.stringify(changes) }),
    onSuccess: invalidate
  });

  const reviewMutation = useMutation({
    mutationFn: ({ versionId, status }: { versionId: string; status: 'approved' | 'rejected' }) =>
      apiV2(`/api/v2/rule-versions/${versionId}`, { method: 'PATCH', body: JSON.stringify({ status }) }),
    onSuccess: invalidate
  });

  if (isLoading) return <LoadingState label="Loading rule…" />;
  if (error) return <ErrorState error={error} />;
  if (!rule) return null;

  function diffFromCurrent(): RuleEditableFields {
    if (!rule) return {};
    const changes: RuleEditableFields = {};
    if (form.enabled !== rule.enabled) changes.enabled = form.enabled;
    if (form.severity !== rule.severity) changes.severity = form.severity;
    if (form.confidence !== rule.confidence) changes.confidence = form.confidence;
    if (form.suppressionWindowSeconds !== rule.suppressionWindowSeconds) changes.suppressionWindowSeconds = form.suppressionWindowSeconds;
    if (form.description !== rule.description) changes.description = form.description;
    if ((form.falsePositiveGuidance ?? '') !== (rule.falsePositiveGuidance ?? '')) changes.falsePositiveGuidance = form.falsePositiveGuidance;
    if ((form.recommendedAction ?? '') !== (rule.recommendedAction ?? '')) changes.recommendedAction = form.recommendedAction;
    return changes;
  }

  const pendingChanges = diffFromCurrent();
  const hasChanges = Object.keys(pendingChanges).length > 0;
  const hasPendingVersion = versionsQuery.data?.some((v) => v.status === 'pending') ?? false;

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">Rule {rule.ruleKey}</p>
          <h1>{rule.name}</h1>
        </div>
        <div className="top-actions">
          <span className={`severity ${rule.severity}`}>{rule.severity}</span>
          <span className="count-pill">{rule.enabled ? 'enabled' : 'disabled'}</span>
        </div>
      </div>

      <section className="panel chart-panel">
        <div className="panel-heading">
          <h2>Definition</h2>
        </div>
        <div style={{ padding: 18 }}>
          <p className="summary">{rule.description}</p>
          <div className="tags" style={{ marginTop: 12 }}>
            {rule.mitreTactics.map((t) => (
              <span key={t}>{t}</span>
            ))}
            {rule.mitreTechniques.map((t) => (
              <span key={t}>{t}</span>
            ))}
          </div>
          {rule.falsePositiveGuidance && (
            <>
              <h3>False-positive guidance</h3>
              <p className="muted">{rule.falsePositiveGuidance}</p>
            </>
          )}
          {rule.recommendedAction && (
            <>
              <h3>Recommended action</h3>
              <p className="muted">{rule.recommendedAction}</p>
            </>
          )}
        </div>
      </section>

      <section className="panel chart-panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">Requires approval before it takes effect</p>
            <h2>Propose an edit</h2>
          </div>
        </div>
        <div style={{ padding: 18 }}>
          <p className="muted" style={{ marginBottom: 14 }}>
            Editable here: enabled, severity, confidence, suppression window, and the guidance text below — these are
            what the detection engine actually reads live from Postgres. The rule's underlying match logic
            (pattern/threshold/correlation) is defined in code and isn't editable from this page.
          </p>
          {hasPendingVersion && (
            <div className="error-banner" style={{ background: '#1a2440', borderColor: '#2a3d58', color: '#9db4d9' }}>
              This rule already has a pending version awaiting review — review or reject it below before proposing
              another change.
            </div>
          )}
          {proposeMutation.error && <div className="error-banner">{(proposeMutation.error as Error).message}</div>}

          <div className="filters" style={{ gridTemplateColumns: '1fr 1fr', borderBottom: 'none', padding: 0, marginBottom: 12 }}>
            <label>
              <small className="muted">Severity</small>
              <select value={form.severity} onChange={(e) => setForm((f) => ({ ...f, severity: e.target.value as SeverityV2 }))}>
                {SEVERITIES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </label>
            <label>
              <small className="muted">Confidence (0-100)</small>
              <input
                type="number"
                min={0}
                max={100}
                value={form.confidence ?? 0}
                onChange={(e) => setForm((f) => ({ ...f, confidence: Number(e.target.value) }))}
              />
            </label>
            <label>
              <small className="muted">Suppression window (seconds)</small>
              <input
                type="number"
                min={0}
                value={form.suppressionWindowSeconds ?? 0}
                onChange={(e) => setForm((f) => ({ ...f, suppressionWindowSeconds: Number(e.target.value) }))}
              />
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 18 }}>
              <input type="checkbox" checked={form.enabled ?? true} onChange={(e) => setForm((f) => ({ ...f, enabled: e.target.checked }))} />
              <small className="muted">Enabled</small>
            </label>
          </div>

          <label style={{ display: 'block', marginBottom: 12 }}>
            <small className="muted">Description</small>
            <textarea
              value={form.description ?? ''}
              onChange={(e) => setForm((f) => ({ ...f, description: e.target.value }))}
              rows={2}
              style={{ width: '100%', resize: 'vertical' }}
            />
          </label>
          <label style={{ display: 'block', marginBottom: 12 }}>
            <small className="muted">False-positive guidance</small>
            <textarea
              value={form.falsePositiveGuidance ?? ''}
              onChange={(e) => setForm((f) => ({ ...f, falsePositiveGuidance: e.target.value }))}
              rows={2}
              style={{ width: '100%', resize: 'vertical' }}
            />
          </label>
          <label style={{ display: 'block', marginBottom: 16 }}>
            <small className="muted">Recommended action</small>
            <textarea
              value={form.recommendedAction ?? ''}
              onChange={(e) => setForm((f) => ({ ...f, recommendedAction: e.target.value }))}
              rows={2}
              style={{ width: '100%', resize: 'vertical' }}
            />
          </label>

          <button
            disabled={!hasChanges || hasPendingVersion || proposeMutation.isPending}
            onClick={() => proposeMutation.mutate(pendingChanges)}
          >
            {proposeMutation.isPending ? 'Submitting…' : 'Propose change for approval'}
          </button>
        </div>
      </section>

      <section className="panel chart-panel">
        <div className="panel-heading">
          <h2>Version history</h2>
        </div>
        <div style={{ padding: 18 }}>
          {reviewMutation.error instanceof ApiError && reviewMutation.error.status === 403 && (
            <div className="error-banner">You don't have permission to approve or reject rule changes.</div>
          )}
          {versionsQuery.data && versionsQuery.data.length === 0 && <div className="empty">No proposed changes yet.</div>}
          {versionsQuery.data?.map((version) => (
            <div key={version.id} className="alert-card">
              <div className="alert-top">
                <span>v{version.version}</span>
                <span>{new Date(version.createdAt).toLocaleString()}</span>
              </div>
              <p className="mono" style={{ fontSize: 11 }}>
                {Object.entries(version.definition.changes)
                  .map(([field, value]) => `${field}: ${JSON.stringify(value)}`)
                  .join('  •  ')}
              </p>
              <div className="alert-meta">
                <span>{version.status}</span>
                {version.status === 'pending' && (
                  <div style={{ display: 'flex', gap: 6 }}>
                    <button
                      className="secondary"
                      style={{ fontSize: 11, padding: '6px 9px' }}
                      disabled={reviewMutation.isPending}
                      onClick={() => reviewMutation.mutate({ versionId: version.id, status: 'approved' })}
                    >
                      Approve
                    </button>
                    <button
                      className="secondary"
                      style={{ fontSize: 11, padding: '6px 9px' }}
                      disabled={reviewMutation.isPending}
                      onClick={() => reviewMutation.mutate({ versionId: version.id, status: 'rejected' })}
                    >
                      Reject
                    </button>
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="panel">
        <div className="panel-heading">
          <h2>Pending tuning recommendations</h2>
        </div>
        <div style={{ padding: 18 }}>
          {rule.tuningRecommendations.length === 0 && <div className="empty">No tuning recommendations for this rule.</div>}
          {rule.tuningRecommendations.map((rec) => (
            <div key={rec.id} className="alert-card">
              <strong>{rec.recommendationType.replace(/_/g, ' ')}</strong>
              <p>{rec.rationale}</p>
              <span>{rec.status}</span>
            </div>
          ))}
        </div>
      </section>

      <p className="muted" style={{ marginTop: 16 }}>
        <Link to="/rules">← Back to rules</Link>
      </p>
    </>
  );
}
