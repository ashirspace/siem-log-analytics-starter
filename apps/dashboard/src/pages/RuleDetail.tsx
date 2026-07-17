import { useQuery } from '@tanstack/react-query';
import { Link, useParams } from 'react-router-dom';
import { apiV2 } from '../lib/apiClient';
import type { RuleV2 } from '../types-v2';
import { ErrorState, LoadingState } from '../components/StateViews';

interface RuleDetailResponse extends RuleV2 {
  feedback: Array<{ id: string; feedbackType: string; createdAt: string }>;
  tuningRecommendations: Array<{ id: string; recommendationType: string; rationale: string; status: string }>;
}

export function RuleDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { data: rule, error, isLoading } = useQuery({
    queryKey: ['rule', id],
    queryFn: () => apiV2<RuleDetailResponse>(`/api/v2/rules/${id}`),
    enabled: Boolean(id)
  });

  if (isLoading) return <LoadingState label="Loading rule…" />;
  if (error) return <ErrorState error={error} />;
  if (!rule) return null;

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">Rule {rule.ruleKey}</p>
          <h1>{rule.name}</h1>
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
