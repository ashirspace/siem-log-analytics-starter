import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { API_URL, apiV2, getAccessToken } from '../lib/apiClient';
import type { SourceV2 } from '../types-v2';
import { EmptyState, ErrorState, LoadingState } from '../components/StateViews';

interface OnboardingResult {
  source: SourceV2;
  key: { id: string; prefix: string; plaintext: string; shownOnce: true };
  ingestionEndpoint: string;
  curlCommand: string;
}

const SOURCE_TYPES = [
  ['application_json', 'Application JSON'],
  ['nginx', 'Nginx'],
  ['linux', 'Linux system logs'],
  ['windows', 'Windows Event Logs'],
  ['custom_http', 'Custom HTTP']
] as const;

export function SourcesPage() {
  const queryClient = useQueryClient();
  const [name, setName] = useState('');
  const [sourceType, setSourceType] = useState<(typeof SOURCE_TYPES)[number][0]>('application_json');
  const [onboarding, setOnboarding] = useState<OnboardingResult | null>(null);
  const [actionMessage, setActionMessage] = useState('');
  const { data, error, isLoading } = useQuery({
    queryKey: ['sources'],
    queryFn: () => apiV2<SourceV2[]>('/api/v1/sources'),
    refetchInterval: 30_000
  });

  const createSource = useMutation({
    mutationFn: () => apiV2<OnboardingResult>('/api/v1/sources', {
      method: 'POST',
      body: JSON.stringify({ name, sourceType })
    }),
    onSuccess: (result) => {
      setOnboarding(result);
      setName('');
      void queryClient.invalidateQueries({ queryKey: ['sources'] });
    }
  });

  async function rotateKey(source: SourceV2) {
    const key = await apiV2<{ plaintext: string; prefix: string }>(`/api/v1/sources/${source.id}/keys/rotate`, {
      method: 'POST',
      body: JSON.stringify({})
    });
    setActionMessage(`New key for ${source.name} (copy now): ${key.plaintext}`);
  }

  async function testSource(source: SourceV2) {
    const result = await apiV2<{ message: string }>(`/api/v1/sources/${source.id}/test`, { method: 'POST' });
    setActionMessage(result.message);
  }

  async function downloadConfig(source: SourceV2) {
    const response = await fetch(`${API_URL}/api/v1/sources/${source.id}/config/fluent-bit`, {
      headers: { authorization: `Bearer ${getAccessToken() ?? ''}` }
    });
    if (!response.ok) throw new Error('Unable to download collector configuration');
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `${source.name.replace(/[^a-z0-9]+/gi, '-').toLowerCase()}-fluent-bit.conf`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">Source onboarding</p>
          <h1>Sources</h1>
          <p className="page-description">Create a source, copy its one-time key, test it, and monitor its connection.</p>
        </div>
      </div>

      <section className="panel chart-panel">
        <div className="panel-heading"><h2>Connect a new log source</h2></div>
        <form
          className="filters"
          onSubmit={(event) => {
            event.preventDefault();
            if (name.trim()) createSource.mutate();
          }}
        >
          <input value={name} onChange={(event) => setName(event.target.value)} placeholder="Source name, e.g. ABP News Nginx" required />
          <select value={sourceType} onChange={(event) => setSourceType(event.target.value as typeof sourceType)}>
            {SOURCE_TYPES.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
          <button type="submit" disabled={createSource.isPending}>{createSource.isPending ? 'Creating…' : 'Create source'}</button>
        </form>
        {createSource.error && <ErrorState error={createSource.error} />}
      </section>

      {onboarding && (
        <section className="panel chart-panel">
          <div className="panel-heading"><div><p className="eyebrow">Shown once</p><h2>Copy this API key now</h2></div></div>
          <div style={{ padding: 18 }}>
            <p><strong>{onboarding.source.name}</strong> · {onboarding.source.id}</p>
            <pre className="summary">{onboarding.key.plaintext}</pre>
            <p><strong>Endpoint:</strong> {onboarding.ingestionEndpoint}</p>
            <pre className="summary">{onboarding.curlCommand}</pre>
            <button onClick={() => void navigator.clipboard.writeText(onboarding.key.plaintext)}>Copy API key</button>
          </div>
        </section>
      )}
      {actionMessage && <div className="error-banner">{actionMessage}</div>}

      {isLoading && <LoadingState label="Loading sources…" />}
      {error && <ErrorState error={error} />}
      {data && data.length === 0 && <EmptyState label="No sources yet. Use the onboarding form above." />}

      {data && data.length > 0 && (
        <div className="table-wrap panel">
          <table>
            <thead><tr><th>Name</th><th>Type / parser</th><th>Last event</th><th>Accepted / rejected</th><th>Status</th><th>Actions</th></tr></thead>
            <tbody>
              {data.map((source) => (
                <tr key={source.id}>
                  <td><strong>{source.name}</strong><small>{source.id}</small></td>
                  <td>{source.sourceType}<small>{source.parserName}</small></td>
                  <td>{source.lastSeenAt ? new Date(source.lastSeenAt).toLocaleString() : 'never'}</td>
                  <td>{source.eventsReceived} / {source.eventsRejected}</td>
                  <td><span className={`severity ${source.health === 'healthy' ? 'info' : source.health === 'delayed' ? 'medium' : source.health === 'disabled' ? 'low' : 'critical'}`}>{source.health}</span></td>
                  <td>
                    <div className="attack-buttons">
                      <button className="secondary" onClick={() => void testSource(source)}>Test</button>
                      <button className="secondary" onClick={() => void rotateKey(source)}>Rotate key</button>
                      <button className="secondary" onClick={() => void downloadConfig(source)}>Fluent Bit</button>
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
