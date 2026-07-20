import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { apiV2 } from '../lib/apiClient';
import type { RuleV2 } from '../types-v2';
import { EmptyState, ErrorState, LoadingState } from '../components/StateViews';

export function RulesPage() {
  const { data, error, isLoading } = useQuery({
    queryKey: ['rules'],
    queryFn: () => apiV2<RuleV2[]>('/api/v2/rules')
  });

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">Detection engine</p>
          <h1>Rules</h1>
          <p className="page-description">Understand and manage the logic protecting your environment.</p>
        </div>
      </div>

      {isLoading && <LoadingState label="Loading rules…" />}
      {error && <ErrorState error={error} />}
      {data && data.length === 0 && <EmptyState label="No rules synced yet — start the worker to populate this list." />}

      {data && data.length > 0 && (
        <div className="table-wrap panel">
          <table>
            <thead>
              <tr>
                <th>Rule</th>
                <th>Type</th>
                <th>Severity</th>
                <th>Confidence</th>
                <th>Version</th>
              </tr>
            </thead>
            <tbody>
              {data.map((rule) => (
                <tr key={rule.id}>
                  <td>
                    <Link to={`/rules/${rule.id}`}>
                      <strong>{rule.name}</strong>
                      <small>{rule.ruleKey}</small>
                    </Link>
                  </td>
                  <td>{rule.ruleType}</td>
                  <td>
                    <span className={`severity ${rule.severity}`}>{rule.severity}</span>
                  </td>
                  <td>{rule.confidence}%</td>
                  <td>v{rule.currentVersion}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
