import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { API_URL, apiV2, getAccessToken } from '../lib/apiClient';
import type { SourceHttpConfiguration, SourceV2 } from '../types-v2';
import { EmptyState, ErrorState, LoadingState } from '../components/StateViews';

interface OnboardingResult {
  source: SourceV2;
  key: { id: string; prefix: string; plaintext: string; shownOnce: true };
  ingestionEndpoint: string;
  httpConfiguration: SourceHttpConfiguration & {
    authentication: SourceHttpConfiguration['authentication'] & {
      value: string;
      shownOnce: true;
    };
  };
  activationRequired: boolean;
  curlCommand: string;
}

const SOURCE_TYPES = [
  ['application_json', 'Application JSON'],
  ['nginx', 'Nginx'],
  ['linux', 'Linux system logs'],
  ['windows', 'Windows Event Logs'],
  ['custom_http', 'Custom HTTP']
] as const;

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'The source operation failed';
}

export function SourcesPage() {
  const queryClient = useQueryClient();
  const [name, setName] = useState('');
  const [sourceType, setSourceType] = useState<(typeof SOURCE_TYPES)[number][0]>('application_json');
  const [onboarding, setOnboarding] = useState<OnboardingResult | null>(null);
  const [actionMessage, setActionMessage] = useState('');
  const [actionError, setActionError] = useState('');
  const { data, error, isLoading } = useQuery({
    queryKey: ['sources'],
    queryFn: () => apiV2<SourceV2[]>('/api/v1/sources'),
    refetchInterval: 30_000
  });
  const { data: httpConfiguration } = useQuery({
    queryKey: ['sources', 'http-configuration'],
    queryFn: () => apiV2<SourceHttpConfiguration>('/api/v1/sources/http-configuration')
  });

  const createSource = useMutation({
    mutationFn: () => apiV2<OnboardingResult>('/api/v1/sources', {
      method: 'POST',
      body: JSON.stringify({ name, sourceType })
    }),
    onSuccess: (result) => {
      setOnboarding(result);
      setName('');
      setActionError('');
      setActionMessage(result.activationRequired
        ? `${result.source.name} was created inactive. Activate it when you are ready to switch ingestion.`
        : `${result.source.name} is the active HTTP source.`);
      void queryClient.invalidateQueries({ queryKey: ['sources'] });
    }
  });

  const sourceCount = data?.length ?? 0;
  const sourceLimit = httpConfiguration?.limits.sourcesPerTenant ?? 3;
  const activeCount = data?.filter((source) => source.enabled).length ?? 0;
  const atLimit = sourceCount >= sourceLimit;

  async function runSourceAction(
    source: SourceV2,
    action: 'activate' | 'deactivate' | 'test' | 'rotate' | 'delete'
  ) {
    setActionError('');
    try {
      if (action === 'delete') {
        const confirmed = window.confirm(
          `Delete source "${source.name}"? Its API keys will be revoked. Historical logs and alerts will be preserved.`
        );
        if (!confirmed) return;
        await apiV2<void>(`/api/v1/sources/${source.id}`, { method: 'DELETE' });
        if (onboarding?.source.id === source.id) setOnboarding(null);
        setActionMessage(`${source.name} was deleted. Historical logs and alerts were preserved.`);
      } else if (action === 'activate' || action === 'deactivate') {
        const enabled = action === 'activate';
        await apiV2<SourceV2>(`/api/v1/sources/${source.id}`, {
          method: 'PATCH',
          body: JSON.stringify({ enabled })
        });
        setActionMessage(enabled
          ? `${source.name} is active. Every other source is now inactive.`
          : `${source.name} is inactive and cannot ingest logs.`);
      } else if (action === 'rotate') {
        const key = await apiV2<{ plaintext: string }>(`/api/v1/sources/${source.id}/keys/rotate`, {
          method: 'POST',
          body: JSON.stringify({})
        });
        setActionMessage(`New key for ${source.name} — copy it now: ${key.plaintext}`);
      } else {
        const result = await apiV2<{ message: string }>(`/api/v1/sources/${source.id}/test`, {
          method: 'POST'
        });
        setActionMessage(result.message);
      }
      await queryClient.invalidateQueries({ queryKey: ['sources'] });
    } catch (actionFailure) {
      setActionError(errorMessage(actionFailure));
    }
  }

  async function downloadHttpConfig(source: SourceV2) {
    setActionError('');
    try {
      const response = await fetch(`${API_URL}/api/v1/sources/${source.id}/config/http`, {
        headers: { authorization: `Bearer ${getAccessToken() ?? ''}` }
      });
      if (!response.ok) {
        const body = await response.json().catch(() => ({ error: 'Unable to download HTTP configuration' }));
        throw new Error(body.error ?? 'Unable to download HTTP configuration');
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `${source.name.replace(/[^a-z0-9]+/gi, '-').toLowerCase()}-http-config.json`;
      anchor.click();
      URL.revokeObjectURL(url);
      setActionMessage(`Downloaded the backend HTTP configuration for ${source.name}.`);
    } catch (downloadFailure) {
      setActionError(errorMessage(downloadFailure));
    }
  }

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">HTTP ingestion over AWS</p>
          <h1>Sources</h1>
          <p className="page-description">Connect websites directly to the backend HTTP endpoint and stream logs through AWS SNS/SQS.</p>
        </div>
        <div className="top-actions">
          <span className={`source-limit-chip ${atLimit ? 'at-limit' : ''}`}>{sourceCount} / {sourceLimit} sources</span>
          <span className={`source-limit-chip ${activeCount === 1 ? 'active' : ''}`}>{activeCount} / 1 active</span>
        </div>
      </div>

      <section className="panel source-http-panel">
        <div className="panel-heading">
          <div><p className="eyebrow">Backend-managed configuration</p><h2>Website → HTTP API → AWS SNS/SQS → Live Logs</h2></div>
        </div>
        <div className="source-http-grid">
          <div><small>Method and endpoint</small><strong>{httpConfiguration?.method ?? 'POST'}</strong><code>{httpConfiguration?.endpoint ?? 'Loading…'}</code></div>
          <div><small>Authentication</small><strong>API key header</strong><code>{httpConfiguration?.authentication.header ?? 'X-API-Key'}</code></div>
          <div><small>Durable delivery</small><strong>{httpConfiguration?.delivery.provider.toUpperCase() ?? 'AWS'}</strong><code>{httpConfiguration?.delivery.transport ?? 'SNS/SQS'}</code></div>
        </div>
        <p className="source-http-note">Create a source once, copy its one-time key, and send JSON from your website backend. Inactive sources are rejected at ingestion; activating one source automatically deactivates all others.</p>
      </section>

      <section className="panel chart-panel">
        <div className="panel-heading">
          <div><h2>Create an HTTP source</h2><small>Maximum three configured sources; only one can be active.</small></div>
        </div>
        <form
          className="filters source-create-form"
          onSubmit={(event) => {
            event.preventDefault();
            if (name.trim() && !atLimit) createSource.mutate();
          }}
        >
          <input value={name} onChange={(event) => setName(event.target.value)} placeholder="Source name, e.g. ABP Portal Production" required disabled={atLimit} />
          <select value={sourceType} onChange={(event) => setSourceType(event.target.value as typeof sourceType)} disabled={atLimit}>
            {SOURCE_TYPES.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
          <button type="submit" disabled={atLimit || createSource.isPending}>{createSource.isPending ? 'Creating…' : 'Create source'}</button>
        </form>
        {atLimit && <div className="source-limit-message">Source limit reached. Delete an unused source before creating another.</div>}
        {createSource.error && <ErrorState error={createSource.error} />}
      </section>

      {onboarding && (
        <section className="panel chart-panel source-onboarding-result">
          <div className="panel-heading"><div><p className="eyebrow">Shown once</p><h2>Connect {onboarding.source.name}</h2></div></div>
          <div>
            {onboarding.activationRequired && <div className="source-warning">This source is inactive because another source is already active. Activate it from the table before sending logs.</div>}
            <label>Source API key</label>
            <div className="copy-field"><code>{onboarding.key.plaintext}</code><button onClick={() => void navigator.clipboard.writeText(onboarding.key.plaintext)}>Copy key</button></div>
            <label>HTTP request</label>
            <pre className="summary">{onboarding.curlCommand}</pre>
            <button onClick={() => void navigator.clipboard.writeText(onboarding.curlCommand)}>Copy curl command</button>
          </div>
        </section>
      )}

      {actionMessage && <div className="success-banner">{actionMessage}</div>}
      {actionError && <div className="error-banner">{actionError}</div>}
      {isLoading && <LoadingState label="Loading sources…" />}
      {error && <ErrorState error={error} />}
      {data && data.length === 0 && <EmptyState label="No sources yet. Create an HTTP source above." />}

      {data && data.length > 0 && (
        <div className="table-wrap panel">
          <table>
            <thead><tr><th>Name</th><th>Type / transport</th><th>Last event</th><th>Accepted / rejected</th><th>State</th><th>Actions</th></tr></thead>
            <tbody>
              {data.map((source) => (
                <tr key={source.id}>
                  <td><strong>{source.name}</strong><small>{source.id}</small></td>
                  <td>{source.sourceType}<small>{source.integration ?? 'http-aws'} · {source.parserName}</small></td>
                  <td>{source.lastSeenAt ? new Date(source.lastSeenAt).toLocaleString() : 'never'}</td>
                  <td>{source.eventsReceived} / {source.eventsRejected}</td>
                  <td>
                    <span className={`severity ${source.enabled ? 'info' : 'low'}`}>{source.enabled ? 'active' : 'inactive'}</span>
                    <small>{source.health}</small>
                  </td>
                  <td>
                    <div className="source-actions">
                      <button className="secondary" onClick={() => void runSourceAction(source, source.enabled ? 'deactivate' : 'activate')}>
                        {source.enabled ? 'Deactivate' : 'Activate'}
                      </button>
                      <button className="secondary" onClick={() => void runSourceAction(source, 'test')}>Test</button>
                      <button className="secondary" onClick={() => void runSourceAction(source, 'rotate')}>Rotate key</button>
                      <button className="secondary" onClick={() => void downloadHttpConfig(source)}>HTTP config</button>
                      <button className="danger-button" onClick={() => void runSourceAction(source, 'delete')}>Delete Source</button>
                    </div>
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
