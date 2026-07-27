import { useEffect, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Link, useNavigate, useParams } from 'react-router';
import { apiV2 } from '../lib/apiClient';
import type {
  ConnectorAuthType,
  ConnectorPaginationType,
  ConnectorType,
  ConnectorV2
} from '../types-v2';
import { ErrorState, LoadingState } from '../components/StateViews';

interface FormState {
  name: string;
  description: string;
  connectorType: ConnectorType;
  source: string;
  sourceType: string;
  parserOverride: string;
  baseUrl: string;
  httpMethod: 'GET' | 'POST';
  headersText: string;
  queryText: string;
  requestBodyText: string;
  timeoutMs: number;
  authenticationType: ConnectorAuthType;
  credentialReference: string;
  authHeaderName: string;
  basicUsername: string;
  eventsPath: string;
  paginationType: ConnectorPaginationType;
  paginationParameter: string;
  nextCursorPath: string;
  nextUrlPath: string;
  timestampParameter: string;
  enabled: boolean;
  pollingIntervalSeconds: number;
  maxEventsPerRun: number;
  maxPagesPerRun: number;
  allowPrivateNetworks: boolean;
  webhookSignatureHeader: string;
  ipAllowlist: string;
}

const EMPTY_FORM: FormState = {
  name: '',
  description: '',
  connectorType: 'http_pull',
  source: 'generic-security-api',
  sourceType: 'cloud',
  parserOverride: 'json',
  baseUrl: '',
  httpMethod: 'GET',
  headersText: '{}',
  queryText: '{}',
  requestBodyText: '',
  timeoutMs: 10_000,
  authenticationType: 'none',
  credentialReference: '',
  authHeaderName: 'x-api-key',
  basicUsername: '',
  eventsPath: 'data.events',
  paginationType: 'none',
  paginationParameter: '',
  nextCursorPath: '',
  nextUrlPath: '',
  timestampParameter: '',
  enabled: false,
  pollingIntervalSeconds: 300,
  maxEventsPerRun: 1000,
  maxPagesPerRun: 20,
  allowPrivateNetworks: false,
  webhookSignatureHeader: '',
  ipAllowlist: ''
};

const STEP_NAMES = ['General', 'HTTP request', 'Authentication', 'Response mapping', 'Schedule', 'Test & save'];

const TEMPLATES: Array<{ label: string; description: string; values: Partial<FormState> }> = [
  {
    label: 'Generic REST API',
    description: 'A configurable JSON security-events endpoint.',
    values: { name: 'Generic Security Events API', source: 'generic-security-api', sourceType: 'cloud', eventsPath: 'data.events', authenticationType: 'bearer_token', credentialReference: 'GENERIC_SECURITY_API_TOKEN', paginationType: 'cursor', paginationParameter: 'cursor', nextCursorPath: 'data.nextCursor' }
  },
  {
    label: 'GitHub audit-style',
    description: 'Starter configuration only; verify fields against your GitHub plan.',
    values: { name: 'GitHub Audit Events', source: 'github-audit', sourceType: 'saas', eventsPath: '$', authenticationType: 'bearer_token', credentialReference: 'GITHUB_AUDIT_TOKEN', paginationType: 'timestamp', timestampParameter: 'phrase', pollingIntervalSeconds: 300 }
  },
  {
    label: 'Cloudflare security-style',
    description: 'Starter mapping for a Cloudflare-like security events response.',
    values: { name: 'Cloudflare Security Events', source: 'cloudflare-security', sourceType: 'cloud', eventsPath: 'result', authenticationType: 'bearer_token', credentialReference: 'CLOUDFLARE_API_TOKEN', paginationType: 'cursor', paginationParameter: 'cursor', nextCursorPath: 'result_info.cursors.after' }
  },
  {
    label: 'Application webhook',
    description: 'Authenticated inbound events with a one-time webhook key.',
    values: { name: 'Internal Application Webhook', connectorType: 'webhook', source: 'internal-app', sourceType: 'application', parserOverride: '', authenticationType: 'none', eventsPath: '', paginationType: 'none', enabled: true }
  }
];

export function ConnectorFormPage() {
  const { id } = useParams<{ id: string }>();
  const editing = Boolean(id);
  const navigate = useNavigate();
  const [step, setStep] = useState(0);
  const [form, setForm] = useState<FormState>(EMPTY_FORM);
  const [validationError, setValidationError] = useState('');
  const [createdWebhook, setCreatedWebhook] = useState<{ connector: ConnectorV2; key: { plaintext: string; prefix: string } } | null>(null);

  const connectorQuery = useQuery({
    queryKey: ['connector', id],
    queryFn: () => apiV2<ConnectorV2>(`/api/v2/connectors/${id}`),
    enabled: editing
  });

  useEffect(() => {
    if (connectorQuery.data) setForm(formFromConnector(connectorQuery.data));
  }, [connectorQuery.data]);

  const save = useMutation({
    mutationFn: async ({ testAfterSave }: { testAfterSave: boolean }) => {
      const body = buildRequestBody(form);
      if (editing) {
        const connector = await apiV2<ConnectorV2>(`/api/v2/connectors/${id}`, { method: 'PATCH', body: JSON.stringify(body) });
        if (testAfterSave && connector.connectorType === 'http_pull') {
          const test = await apiV2<{ message: string }>(`/api/v2/connectors/${connector.id}/test`, { method: 'POST' });
          return { connector, testMessage: test.message };
        }
        return { connector };
      }
      const result = await apiV2<{ connector: ConnectorV2; key?: { plaintext: string; prefix: string } }>('/api/v2/connectors', {
        method: 'POST',
        body: JSON.stringify(body)
      });
      if (testAfterSave && result.connector.connectorType === 'http_pull') {
        const test = await apiV2<{ message: string }>(`/api/v2/connectors/${result.connector.id}/test`, { method: 'POST' });
        return { ...result, testMessage: test.message };
      }
      return result;
    },
    onSuccess: (result) => {
      if (result.connector.connectorType === 'webhook' && result.key) {
        setCreatedWebhook({ connector: result.connector, key: result.key });
      } else {
        navigate(`/connectors/${result.connector.id}`, {
          state: { notice: ('testMessage' in result ? result.testMessage : undefined) ?? 'Connector saved' }
        });
      }
    }
  });

  if (connectorQuery.isLoading) return <LoadingState label="Loading connector…" />;
  if (connectorQuery.error) return <ErrorState error={connectorQuery.error} />;

  if (createdWebhook) {
    return (
      <>
        <div className="topbar"><div><p className="eyebrow">Shown once</p><h1>Webhook connector created</h1><p className="page-description">Copy the inbound key now. Only its HMAC digest is stored.</p></div></div>
        <section className="panel connector-key-result">
          <label>Webhook URL</label>
          <div className="copy-field"><code>{createdWebhook.connector.webhookUrl}</code><button onClick={() => void navigator.clipboard.writeText(createdWebhook.connector.webhookUrl ?? '')}>Copy</button></div>
          <label>Connector key</label>
          <div className="copy-field"><code>{createdWebhook.key.plaintext}</code><button onClick={() => void navigator.clipboard.writeText(createdWebhook.key.plaintext)}>Copy</button></div>
          <div className="connector-form-actions"><Link className="button-link" to={`/connectors/${createdWebhook.connector.id}`}>Open connector</Link></div>
        </section>
      </>
    );
  }

  function update<K extends keyof FormState>(key: K, value: FormState[K]) {
    setForm((current) => ({ ...current, [key]: value }));
  }

  function validateCurrentStep(): boolean {
    setValidationError('');
    if (step === 0 && (!form.name.trim() || !form.source.trim() || !form.sourceType.trim())) {
      setValidationError('Name, source, and source type are required.');
      return false;
    }
    if (step === 1 && form.connectorType === 'http_pull') {
      try {
        const url = new URL(form.baseUrl);
        if (!['https:', 'http:'].includes(url.protocol)) throw new Error();
        parseObject(form.headersText, 'Headers');
        parseObject(form.queryText, 'Query parameters');
        if (form.requestBodyText.trim()) JSON.parse(form.requestBodyText);
      } catch (error) {
        setValidationError(error instanceof Error && error.message ? error.message : 'Enter a valid HTTP(S) URL and valid JSON configuration.');
        return false;
      }
    }
    if (step === 2 && form.authenticationType !== 'none' && !form.credentialReference.trim()) {
      setValidationError('Choose an environment variable that contains this connector credential.');
      return false;
    }
    if (step === 3 && form.connectorType === 'http_pull') {
      if (form.paginationType === 'cursor' && (!form.paginationParameter || !form.nextCursorPath)) {
        setValidationError('Cursor pagination requires both the request parameter and response cursor path.');
        return false;
      }
      if (form.paginationType === 'page_number' && !form.paginationParameter) {
        setValidationError('Page-number pagination requires a request parameter.');
        return false;
      }
      if (form.paginationType === 'next_url' && !form.nextUrlPath) {
        setValidationError('Next-URL pagination requires a response path.');
        return false;
      }
      if (form.paginationType === 'timestamp' && !form.timestampParameter) {
        setValidationError('Timestamp checkpoints require a request parameter.');
        return false;
      }
    }
    return true;
  }

  function moveNext() {
    if (validateCurrentStep()) setStep((current) => Math.min(STEP_NAMES.length - 1, current + 1));
  }

  function submit(testAfterSave: boolean) {
    try {
      setValidationError('');
      buildRequestBody(form);
      save.mutate({ testAfterSave });
    } catch (error) {
      setValidationError(error instanceof Error ? error.message : 'The connector configuration is invalid.');
    }
  }

  return (
    <>
      <div className="topbar">
        <div><p className="eyebrow">{editing ? 'Update connector' : 'Connector wizard'}</p><h1>{editing ? `Edit ${form.name}` : 'Add connector'}</h1><p className="page-description">Credentials stay in server environment variables; only the variable reference is saved.</p></div>
        <Link to={editing ? `/connectors/${id}` : '/connectors'}>Cancel</Link>
      </div>

      <div className="connector-wizard-progress" aria-label={`Step ${step + 1} of ${STEP_NAMES.length}`}>
        {STEP_NAMES.map((name, index) => (
          <button key={name} className={index === step ? 'active' : index < step ? 'complete' : ''} onClick={() => index <= step && setStep(index)}>
            <span>{index + 1}</span>{name}
          </button>
        ))}
      </div>

      <section className="panel connector-wizard">
        {step === 0 && (
          <div className="wizard-section">
            <div className="panel-heading"><div><p className="eyebrow">Step 1</p><h2>General information</h2></div></div>
            {!editing && <div className="template-grid">{TEMPLATES.map((template) => <button className="template-card" key={template.label} onClick={() => setForm((current) => ({ ...current, ...template.values }))}><strong>{template.label}</strong><small>{template.description}</small></button>)}</div>}
            <div className="connector-form-grid">
              <Field label="Connector name" help="A unique, human-readable name."><input value={form.name} onChange={(e) => update('name', e.target.value)} /></Field>
              <Field label="Connector type" help={editing ? 'Connector type cannot be changed after creation.' : 'Pull polls an API; webhook accepts pushed events.'}><select value={form.connectorType} disabled={editing} onChange={(e) => update('connectorType', e.target.value as ConnectorType)}><option value="http_pull">HTTP Pull</option><option value="webhook">Webhook</option></select></Field>
              <Field label="Source" help="Stable source name placed on every raw event."><input value={form.source} onChange={(e) => update('source', e.target.value)} /></Field>
              <Field label="Source type" help="Examples: cloud, saas, application."><input value={form.sourceType} onChange={(e) => update('sourceType', e.target.value)} /></Field>
              <Field label="Parser override" help="Leave blank for automatic parser selection."><input value={form.parserOverride} onChange={(e) => update('parserOverride', e.target.value)} placeholder="json" /></Field>
              <Field label="Description" help="What this connector collects."><textarea rows={3} value={form.description} onChange={(e) => update('description', e.target.value)} /></Field>
            </div>
          </div>
        )}

        {step === 1 && (
          <div className="wizard-section">
            <div className="panel-heading"><div><p className="eyebrow">Step 2</p><h2>{form.connectorType === 'http_pull' ? 'HTTP request' : 'Webhook ingress'}</h2></div></div>
            {form.connectorType === 'http_pull' ? (
              <div className="connector-form-grid">
                <Field wide label="HTTPS URL" help="Production only accepts HTTPS. Redirects and pagination remain on this host."><input type="url" value={form.baseUrl} onChange={(e) => update('baseUrl', e.target.value)} placeholder="https://api.example.com/v1/events" /></Field>
                <Field label="Method" help="GET and JSON POST are supported."><select value={form.httpMethod} onChange={(e) => update('httpMethod', e.target.value as 'GET' | 'POST')}><option>GET</option><option>POST</option></select></Field>
                <Field label="Timeout (ms)" help="Hard limit for each external request."><input type="number" min={1000} max={60000} value={form.timeoutMs} onChange={(e) => update('timeoutMs', Number(e.target.value))} /></Field>
                <Field label="Headers (JSON)" help="Do not put secrets here."><textarea rows={5} className="mono" value={form.headersText} onChange={(e) => update('headersText', e.target.value)} /></Field>
                <Field label="Query parameters (JSON)" help="Static request parameters."><textarea rows={5} className="mono" value={form.queryText} onChange={(e) => update('queryText', e.target.value)} /></Field>
                {form.httpMethod === 'POST' && <Field wide label="JSON request body" help="Static body only; arbitrary templates are not executed."><textarea rows={6} className="mono" value={form.requestBodyText} onChange={(e) => update('requestBodyText', e.target.value)} /></Field>}
              </div>
            ) : <div className="wizard-callout">The webhook URL is generated after save. Every request must include the one-time connector key in <code>X-Connector-Key</code>.</div>}
          </div>
        )}

        {step === 2 && (
          <div className="wizard-section">
            <div className="panel-heading"><div><p className="eyebrow">Step 3</p><h2>Authentication</h2></div></div>
            {form.connectorType === 'http_pull' ? (
              <div className="connector-form-grid">
                <Field label="Authentication type" help="How the server builds the outbound Authorization header."><select value={form.authenticationType} onChange={(e) => update('authenticationType', e.target.value as ConnectorAuthType)}><option value="none">None</option><option value="api_key_header">API key header</option><option value="bearer_token">Bearer token</option><option value="basic_auth">Basic authentication</option><option value="custom_headers">Custom headers</option></select></Field>
                <Field label="Credential environment variable" help="Example: VENDOR_SECURITY_API_TOKEN. The secret itself is never stored."><input value={form.credentialReference} onChange={(e) => update('credentialReference', e.target.value.toUpperCase())} placeholder="VENDOR_API_TOKEN" disabled={form.authenticationType === 'none'} /></Field>
                {form.authenticationType === 'api_key_header' && <Field label="API-key header name" help="Example: x-api-key."><input value={form.authHeaderName} onChange={(e) => update('authHeaderName', e.target.value)} /></Field>}
                {form.authenticationType === 'basic_auth' && <Field label="Username" help="The environment variable contains only the password."><input value={form.basicUsername} onChange={(e) => update('basicUsername', e.target.value)} /></Field>}
                {form.authenticationType === 'custom_headers' && <div className="wizard-callout">The environment variable must contain a JSON object such as <code>{'{"x-api-key":"…","x-account":"…"}'}</code>.</div>}
              </div>
            ) : (
              <div className="connector-form-grid">
                <div className="wizard-callout">A connector-specific API key is mandatory and shown once after creation.</div>
                <Field label="Optional signature header" help="If set, the request must also include an HMAC-SHA256 signature."><input value={form.webhookSignatureHeader} onChange={(e) => update('webhookSignatureHeader', e.target.value)} placeholder="x-webhook-signature" /></Field>
                <Field label="Signature secret environment variable" help="Required only when a signature header is configured."><input value={form.credentialReference} onChange={(e) => update('credentialReference', e.target.value.toUpperCase())} placeholder="APP_WEBHOOK_SECRET" /></Field>
                <Field label="Optional sender IP allowlist" help="Comma-separated exact IPs or IPv4 CIDRs."><input value={form.ipAllowlist} onChange={(e) => update('ipAllowlist', e.target.value)} placeholder="203.0.113.8, 198.51.100.0/24" /></Field>
              </div>
            )}
          </div>
        )}

        {step === 3 && (
          <div className="wizard-section">
            <div className="panel-heading"><div><p className="eyebrow">Step 4</p><h2>Response mapping</h2></div></div>
            {form.connectorType === 'http_pull' ? (
              <div className="connector-form-grid">
                <Field label="Events path" help='Dot path to the event array, such as "data.events". Use "$" for a top-level array.'><input value={form.eventsPath} onChange={(e) => update('eventsPath', e.target.value)} /></Field>
                <Field label="Pagination type" help="How the runner discovers additional pages."><select value={form.paginationType} onChange={(e) => update('paginationType', e.target.value as ConnectorPaginationType)}><option value="none">None</option><option value="cursor">Cursor</option><option value="page_number">Page number</option><option value="next_url">Next URL</option><option value="timestamp">Timestamp checkpoint</option></select></Field>
                {(form.paginationType === 'cursor' || form.paginationType === 'page_number') && <Field label="Request parameter" help="For example cursor or page."><input value={form.paginationParameter} onChange={(e) => update('paginationParameter', e.target.value)} /></Field>}
                {(form.paginationType === 'cursor' || form.paginationType === 'timestamp') && <Field label="Next checkpoint path" help="Optional for timestamps; required for cursor pagination."><input value={form.nextCursorPath} onChange={(e) => update('nextCursorPath', e.target.value)} /></Field>}
                {form.paginationType === 'next_url' && <Field label="Next URL path" help="The returned URL must stay on the configured host."><input value={form.nextUrlPath} onChange={(e) => update('nextUrlPath', e.target.value)} /></Field>}
                {form.paginationType === 'timestamp' && <Field label="Timestamp request parameter" help="Examples: since, start_time, updated_after."><input value={form.timestampParameter} onChange={(e) => update('timestampParameter', e.target.value)} /></Field>}
              </div>
            ) : <div className="wizard-callout">Webhook payloads may be one JSON event or an array. Each event is wrapped in the standard raw-log envelope.</div>}
          </div>
        )}

        {step === 4 && (
          <div className="wizard-section">
            <div className="panel-heading"><div><p className="eyebrow">Step 5</p><h2>Schedule and limits</h2></div></div>
            <div className="connector-form-grid">
              <Field label="Enabled" help={form.connectorType === 'http_pull' ? 'Scheduled polling starts when enabled.' : 'Webhook requests are accepted when enabled.'}><label className="checkbox-field"><input type="checkbox" checked={form.enabled} onChange={(e) => update('enabled', e.target.checked)} /> Enable this connector</label></Field>
              {form.connectorType === 'http_pull' && <Field label="Polling interval (seconds)" help="Minimum 30 seconds."><input type="number" min={30} max={86400} value={form.pollingIntervalSeconds} onChange={(e) => update('pollingIntervalSeconds', Number(e.target.value))} /></Field>}
              <Field label="Maximum events per run" help="Hard safety cap applied before publishing."><input type="number" min={1} max={10000} value={form.maxEventsPerRun} onChange={(e) => update('maxEventsPerRun', Number(e.target.value))} /></Field>
              {form.connectorType === 'http_pull' && <Field label="Maximum pages per run" help="Hard pagination safety cap."><input type="number" min={1} max={100} value={form.maxPagesPerRun} onChange={(e) => update('maxPagesPerRun', Number(e.target.value))} /></Field>}
              {form.connectorType === 'http_pull' && <Field label="Internal network access" help="Also requires the server-wide administrator setting. Metadata and loopback remain blocked."><label className="checkbox-field"><input type="checkbox" checked={form.allowPrivateNetworks} onChange={(e) => update('allowPrivateNetworks', e.target.checked)} /> Allow private networks</label></Field>}
            </div>
          </div>
        )}

        {step === 5 && (
          <div className="wizard-section">
            <div className="panel-heading"><div><p className="eyebrow">Step 6</p><h2>Review, test, and save</h2></div></div>
            <div className="connector-review">
              <dl><div><dt>Name</dt><dd>{form.name}</dd></div><div><dt>Type</dt><dd>{form.connectorType}</dd></div><div><dt>Source</dt><dd>{form.source}</dd></div><div><dt>Status after save</dt><dd>{form.enabled ? 'enabled' : 'disabled'}</dd></div>{form.connectorType === 'http_pull' && <><div><dt>URL</dt><dd>{form.baseUrl}</dd></div><div><dt>Schedule</dt><dd>Every {form.pollingIntervalSeconds}s</dd></div></>}</dl>
              <div className="wizard-callout">{form.connectorType === 'http_pull' ? 'Test Connection makes one limited request, does not publish events, and does not advance the checkpoint.' : 'After saving, copy the webhook key immediately. It cannot be recovered later.'}</div>
            </div>
          </div>
        )}

        {(validationError || save.error) && <div className="error-banner">{validationError || (save.error as Error).message}</div>}
        <div className="connector-form-actions">
          <button className="secondary" disabled={step === 0 || save.isPending} onClick={() => setStep((current) => Math.max(0, current - 1))}>Back</button>
          {step < STEP_NAMES.length - 1 ? (
            <button onClick={moveNext}>Continue</button>
          ) : (
            <>
              {form.connectorType === 'http_pull' && <button className="secondary" disabled={save.isPending} onClick={() => submit(true)}>{save.isPending ? 'Testing…' : 'Test Connection'}</button>}
              <button disabled={save.isPending} onClick={() => submit(false)}>{save.isPending ? 'Saving…' : 'Save Connector'}</button>
            </>
          )}
        </div>
      </section>
    </>
  );
}

function Field({ label, help, wide, children }: { label: string; help: string; wide?: boolean; children: React.ReactNode }) {
  return <label className={`connector-field ${wide ? 'wide' : ''}`}><span>{label}</span>{children}<small>{help}</small></label>;
}

function parseObject(value: string, name: string): Record<string, string> {
  const parsed = JSON.parse(value || '{}') as unknown;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error(`${name} must be a JSON object.`);
  const entries = Object.entries(parsed as Record<string, unknown>);
  if (entries.some(([, item]) => typeof item !== 'string')) throw new Error(`${name} values must all be strings.`);
  return Object.fromEntries(entries) as Record<string, string>;
}

function buildRequestBody(form: FormState) {
  if (form.webhookSignatureHeader && !form.credentialReference) throw new Error('A signature header requires a signature-secret environment variable.');
  const requestBody = form.requestBodyText.trim() ? JSON.parse(form.requestBodyText) : undefined;
  return {
    name: form.name.trim(),
    description: form.description.trim() || null,
    connectorType: form.connectorType,
    source: form.source.trim(),
    sourceType: form.sourceType.trim(),
    parserOverride: form.parserOverride.trim() || null,
    enabled: form.enabled,
    baseUrl: form.connectorType === 'http_pull' ? form.baseUrl.trim() : null,
    httpMethod: form.httpMethod,
    headers: parseObject(form.headersText, 'Headers'),
    queryParameters: parseObject(form.queryText, 'Query parameters'),
    requestBody,
    timeoutMs: form.timeoutMs,
    authenticationType: form.connectorType === 'http_pull' ? form.authenticationType : 'none',
    credentialReference:
      form.connectorType === 'http_pull' && form.authenticationType === 'none'
        ? null
        : form.credentialReference.trim() || null,
    authenticationConfig: {
      ...(form.authenticationType === 'api_key_header' ? { headerName: form.authHeaderName.trim() } : {}),
      ...(form.authenticationType === 'basic_auth' ? { username: form.basicUsername.trim() } : {})
    },
    eventsPath: form.connectorType === 'http_pull' ? form.eventsPath.trim() || null : null,
    paginationType: form.connectorType === 'http_pull' ? form.paginationType : 'none',
    paginationParameter: form.paginationParameter.trim() || null,
    nextCursorPath: form.nextCursorPath.trim() || null,
    nextUrlPath: form.nextUrlPath.trim() || null,
    timestampParameter: form.timestampParameter.trim() || null,
    pollingIntervalSeconds: form.pollingIntervalSeconds,
    maxEventsPerRun: form.maxEventsPerRun,
    maxPagesPerRun: form.maxPagesPerRun,
    allowPrivateNetworks: form.allowPrivateNetworks,
    webhookSignatureHeader: form.webhookSignatureHeader.trim() || null,
    ipAllowlist: form.ipAllowlist.split(',').map((entry) => entry.trim()).filter(Boolean)
  };
}

function formFromConnector(connector: ConnectorV2): FormState {
  return {
    ...EMPTY_FORM,
    name: connector.name,
    description: connector.description ?? '',
    connectorType: connector.connectorType,
    source: connector.source,
    sourceType: connector.sourceType,
    parserOverride: connector.parserOverride ?? '',
    baseUrl: connector.baseUrl ?? '',
    httpMethod: connector.httpMethod,
    headersText: JSON.stringify(connector.headers, null, 2),
    queryText: JSON.stringify(connector.queryParameters, null, 2),
    requestBodyText: connector.requestBody === null || connector.requestBody === undefined ? '' : JSON.stringify(connector.requestBody, null, 2),
    timeoutMs: connector.timeoutMs,
    authenticationType: connector.authenticationType,
    credentialReference: connector.credentialReference ?? '',
    authHeaderName: String(connector.authenticationConfig.headerName ?? 'x-api-key'),
    basicUsername: String(connector.authenticationConfig.username ?? ''),
    eventsPath: connector.eventsPath ?? '',
    paginationType: connector.paginationType,
    paginationParameter: connector.paginationParameter ?? '',
    nextCursorPath: connector.nextCursorPath ?? '',
    nextUrlPath: connector.nextUrlPath ?? '',
    timestampParameter: connector.timestampParameter ?? '',
    enabled: connector.enabled,
    pollingIntervalSeconds: connector.pollingIntervalSeconds,
    maxEventsPerRun: connector.maxEventsPerRun,
    maxPagesPerRun: connector.maxPagesPerRun,
    allowPrivateNetworks: connector.allowPrivateNetworks,
    webhookSignatureHeader: connector.webhookSignatureHeader ?? '',
    ipAllowlist: connector.ipAllowlist.join(', ')
  };
}
