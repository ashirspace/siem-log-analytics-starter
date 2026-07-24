import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { API_URL, apiV2 } from '../lib/apiClient';
import type {
  BackendRuntime,
  HostingProvider,
  WebsiteConnection,
  WebsiteConnectionLog,
  WebsiteConnectionTest
} from '../types-v2';
import { EmptyState, ErrorState, LoadingState } from '../components/StateViews';

type CopyTarget = 'environment' | 'helper' | 'usage' | null;

const HOSTING_PROVIDERS: Array<{ value: HostingProvider; label: string }> = [
  { value: 'aws', label: 'AWS' },
  { value: 'azure', label: 'Microsoft Azure' },
  { value: 'google_cloud', label: 'Google Cloud' },
  { value: 'vercel', label: 'Vercel' },
  { value: 'render', label: 'Render' },
  { value: 'railway', label: 'Railway' },
  { value: 'hostinger', label: 'Hostinger' },
  { value: 'digitalocean', label: 'DigitalOcean' },
  { value: 'vps', label: 'VPS / dedicated server' },
  { value: 'docker', label: 'Docker / Kubernetes' },
  { value: 'other', label: 'Other hosting provider' }
];

const BACKEND_RUNTIMES: Array<{ value: BackendRuntime; label: string }> = [
  { value: 'universal', label: 'Universal HTTP / cURL' },
  { value: 'node', label: 'Node.js / Express' },
  { value: 'nextjs', label: 'Next.js' },
  { value: 'python', label: 'Python' },
  { value: 'django_flask', label: 'Django / Flask' },
  { value: 'php', label: 'PHP' },
  { value: 'laravel', label: 'Laravel' },
  { value: 'java', label: 'Java' },
  { value: 'spring_boot', label: 'Spring Boot' },
  { value: 'dotnet', label: 'C# / .NET' },
  { value: 'go', label: 'Go' },
  { value: 'ruby_rails', label: 'Ruby / Rails' }
];

interface RuntimeSnippets {
  helperLabel: string;
  helperLocation: string;
  helper: string;
  usageLabel: string;
  usageLocation: string;
  usage: string;
}

function formatDate(value: string | null): string {
  return value ? new Date(value).toLocaleString() : 'Not yet';
}

function statusLabel(status: WebsiteConnection['status']): string {
  if (status === 'connected') return 'Connected';
  if (status === 'disconnected') return 'Disconnected';
  return 'Waiting for first log';
}

function providerLabel(provider: HostingProvider): string {
  return HOSTING_PROVIDERS.find((item) => item.value === provider)?.label ?? 'Other hosting provider';
}

function runtimeLabel(runtime: BackendRuntime): string {
  return BACKEND_RUNTIMES.find((item) => item.value === runtime)?.label ?? 'Universal HTTP / cURL';
}

function providerGuidance(provider: HostingProvider): string {
  const guidance: Record<HostingProvider, string> = {
    aws: 'AWS Console → your Lambda, ECS service, App Runner app, or EC2 service → Environment / Secrets',
    azure: 'Azure Portal → your App Service, Function, or Container App → Configuration / Environment variables',
    google_cloud: 'Google Cloud Console → your Cloud Run, Function, GKE workload, or VM service → Variables / Secrets',
    vercel: 'Vercel project → Settings → Environment Variables',
    render: 'Render dashboard → your Web Service → Environment',
    railway: 'Railway project → your Service → Variables',
    hostinger: 'Hostinger hPanel → application settings, or your VPS service environment file',
    digitalocean: 'DigitalOcean App Platform → Settings → App-Level Environment Variables, or your Droplet service file',
    vps: 'Your server-side .env or systemd EnvironmentFile (outside the public web directory)',
    docker: 'Your container environment, Docker Compose env_file, or Kubernetes Secret',
    other: 'Your host control panel → server-side environment variables or secret manager'
  };
  return guidance[provider];
}

function fullIngestionUrl(connection: WebsiteConnection): string {
  return `${API_URL.replace(/\/$/, '')}${connection.ingestionPath}`;
}

function buildEnvironmentSnippet(connection: WebsiteConnection, apiKey?: string): string {
  return [
    `SENTINEL_FLOW_INGEST_URL=${fullIngestionUrl(connection)}`,
    `SENTINEL_FLOW_API_KEY=${apiKey ?? 'REGENERATE_KEY_TO_REVEAL_NEW_SECRET'}`,
    `SENTINEL_FLOW_SOURCE=${connection.sourceName}`
  ].join('\n');
}

function nodeSnippets(connection: WebsiteConnection, isNextJs: boolean): RuntimeSnippets {
  return {
    helperLabel: 'Create the server-side helper',
    helperLocation: isNextJs ? 'Paste into src/lib/sentinel-flow.ts' : 'Paste into src/lib/sentinel-flow.js',
    helper: `// Keep this file server-side. Never import it into browser code.
export async function sendToSentinelFlow(event) {
  const ingestUrl = process.env.SENTINEL_FLOW_INGEST_URL;
  const apiKey = process.env.SENTINEL_FLOW_API_KEY;
  if (!ingestUrl || !apiKey) throw new Error("Sentinel Flow environment variables are missing");

  const response = await fetch(ingestUrl, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "${connection.apiKeyHeader}": apiKey
    },
    body: JSON.stringify({
      timestamp: new Date().toISOString(),
      source: process.env.SENTINEL_FLOW_SOURCE,
      ...event
    })
  });
  if (!response.ok) throw new Error(\`Sentinel Flow returned \${response.status}\`);
}`,
    usageLabel: 'Send an event from a backend handler',
    usageLocation: isNextJs ? 'Use in a Route Handler, Server Action, or API route' : 'Use in an Express route or service',
    usage: `import { sendToSentinelFlow } from "${isNextJs ? '@/lib/sentinel-flow' : './lib/sentinel-flow.js'}";

await sendToSentinelFlow({
  eventType: "authentication",
  action: "login",
  outcome: "success",
  severity: "informational",
  user: user.id,
  sourceIp: clientIp,
  method: "POST",
  url: "/login",
  statusCode: 200,
  message: "User logged in successfully"
}).catch(console.error);`
  };
}

function pythonSnippets(connection: WebsiteConnection, isFramework: boolean): RuntimeSnippets {
  return {
    helperLabel: 'Create the server-side helper',
    helperLocation: isFramework ? 'Paste into your Django/Flask services module' : 'Paste into sentinel_flow.py',
    helper: `import datetime
import json
import os
import urllib.request

def send_to_sentinel_flow(event):
    payload = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "source": os.environ["SENTINEL_FLOW_SOURCE"],
        **event,
    }
    request = urllib.request.Request(
        os.environ["SENTINEL_FLOW_INGEST_URL"],
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "${connection.apiKeyHeader}": os.environ["SENTINEL_FLOW_API_KEY"],
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        if response.status != 202:
            raise RuntimeError(f"Sentinel Flow returned {response.status}")`,
    usageLabel: 'Send an event after a backend action',
    usageLocation: isFramework ? 'Call from a Django view, signal, Flask route, or task' : 'Call from your backend service',
    usage: `from sentinel_flow import send_to_sentinel_flow

send_to_sentinel_flow({
    "eventType": "authentication",
    "action": "login",
    "outcome": "success",
    "severity": "informational",
    "user": str(user.id),
    "sourceIp": client_ip,
    "method": "POST",
    "url": "/login",
    "statusCode": 200,
    "message": "User logged in successfully",
})`
  };
}

function phpSnippets(connection: WebsiteConnection, isLaravel: boolean): RuntimeSnippets {
  return {
    helperLabel: 'Create the server-side helper',
    helperLocation: isLaravel ? 'Paste into app/Services/SentinelFlow.php' : 'Paste into src/SentinelFlow.php',
    helper: `<?php
function sendToSentinelFlow(array $event): void {
    $payload = array_merge([
        "timestamp" => gmdate("c"),
        "source" => getenv("SENTINEL_FLOW_SOURCE"),
    ], $event);

    $request = curl_init(getenv("SENTINEL_FLOW_INGEST_URL"));
    curl_setopt_array($request, [
        CURLOPT_POST => true,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 5,
        CURLOPT_HTTPHEADER => [
            "Content-Type: application/json",
            "${connection.apiKeyHeader}: " . getenv("SENTINEL_FLOW_API_KEY"),
        ],
        CURLOPT_POSTFIELDS => json_encode($payload),
    ]);
    curl_exec($request);
    $status = curl_getinfo($request, CURLINFO_HTTP_CODE);
    curl_close($request);
    if ($status !== 202) throw new RuntimeException("Sentinel Flow returned " . $status);
}`,
    usageLabel: 'Send an event from backend code',
    usageLocation: isLaravel ? 'Call from a controller, listener, job, or middleware' : 'Call after a server-side action',
    usage: `sendToSentinelFlow([
    "eventType" => "authentication",
    "action" => "login",
    "outcome" => "success",
    "severity" => "informational",
    "user" => (string) $user->id,
    "sourceIp" => $request->ip(),
    "method" => "POST",
    "url" => "/login",
    "statusCode" => 200,
    "message" => "User logged in successfully",
]);`
  };
}

function javaSnippets(connection: WebsiteConnection, isSpring: boolean): RuntimeSnippets {
  return {
    helperLabel: 'Create the server-side client',
    helperLocation: isSpring ? 'Paste into a Spring @Service class' : 'Paste into SentinelFlowClient.java',
    helper: `import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

public final class SentinelFlowClient {
  private static final HttpClient HTTP = HttpClient.newHttpClient();

  public static void send(String jsonEvent) throws Exception {
    HttpRequest request = HttpRequest.newBuilder()
      .uri(URI.create(System.getenv("SENTINEL_FLOW_INGEST_URL")))
      .header("Content-Type", "application/json")
      .header("${connection.apiKeyHeader}", System.getenv("SENTINEL_FLOW_API_KEY"))
      .POST(HttpRequest.BodyPublishers.ofString(jsonEvent))
      .build();
    HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 202) {
      throw new IllegalStateException("Sentinel Flow returned " + response.statusCode());
    }
  }
}`,
    usageLabel: 'Send an event from the backend',
    usageLocation: isSpring ? 'Call from a controller, listener, filter, or service' : 'Call after the action you want to monitor',
    usage: `String event = """
{
  "timestamp": "%s",
  "source": "%s",
  "eventType": "authentication",
  "action": "login",
  "outcome": "success",
  "severity": "informational",
  "message": "User logged in successfully"
}
""".formatted(java.time.Instant.now(), System.getenv("SENTINEL_FLOW_SOURCE"));

SentinelFlowClient.send(event);`
  };
}

function runtimeSnippets(connection: WebsiteConnection): RuntimeSnippets {
  if (connection.runtime === 'node' || connection.runtime === 'nextjs') {
    return nodeSnippets(connection, connection.runtime === 'nextjs');
  }
  if (connection.runtime === 'python' || connection.runtime === 'django_flask') {
    return pythonSnippets(connection, connection.runtime === 'django_flask');
  }
  if (connection.runtime === 'php' || connection.runtime === 'laravel') {
    return phpSnippets(connection, connection.runtime === 'laravel');
  }
  if (connection.runtime === 'java' || connection.runtime === 'spring_boot') {
    return javaSnippets(connection, connection.runtime === 'spring_boot');
  }
  if (connection.runtime === 'dotnet') {
    return {
      helperLabel: 'Create the server-side client',
      helperLocation: 'Paste into Services/SentinelFlowClient.cs',
      helper: `using System.Net.Http.Json;

public sealed class SentinelFlowClient(HttpClient http)
{
    public async Task SendAsync(object securityEvent)
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            Environment.GetEnvironmentVariable("SENTINEL_FLOW_INGEST_URL"));
        request.Headers.Add("${connection.apiKeyHeader}",
            Environment.GetEnvironmentVariable("SENTINEL_FLOW_API_KEY"));
        request.Content = JsonContent.Create(securityEvent);
        using var response = await http.SendAsync(request);
        if ((int) response.StatusCode != 202) response.EnsureSuccessStatusCode();
    }
}`,
      usageLabel: 'Send an event from the backend',
      usageLocation: 'Inject the client into a controller, service, or middleware',
      usage: `await sentinelFlow.SendAsync(new {
    timestamp = DateTimeOffset.UtcNow,
    source = Environment.GetEnvironmentVariable("SENTINEL_FLOW_SOURCE"),
    eventType = "authentication",
    action = "login",
    outcome = "success",
    severity = "informational",
    user = user.Id,
    message = "User logged in successfully"
});`
    };
  }
  if (connection.runtime === 'go') {
    return {
      helperLabel: 'Create the server-side client',
      helperLocation: 'Paste into internal/sentinelflow/client.go',
      helper: `package sentinelflow

import (
  "bytes"
  "encoding/json"
  "fmt"
  "net/http"
  "os"
  "time"
)

func Send(event map[string]any) error {
  event["timestamp"] = time.Now().UTC().Format(time.RFC3339Nano)
  event["source"] = os.Getenv("SENTINEL_FLOW_SOURCE")
  body, err := json.Marshal(event)
  if err != nil { return err }
  req, err := http.NewRequest(http.MethodPost, os.Getenv("SENTINEL_FLOW_INGEST_URL"), bytes.NewReader(body))
  if err != nil { return err }
  req.Header.Set("Content-Type", "application/json")
  req.Header.Set("${connection.apiKeyHeader}", os.Getenv("SENTINEL_FLOW_API_KEY"))
  response, err := http.DefaultClient.Do(req)
  if err != nil { return err }
  defer response.Body.Close()
  if response.StatusCode != http.StatusAccepted { return fmt.Errorf("Sentinel Flow returned %d", response.StatusCode) }
  return nil
}`,
      usageLabel: 'Send an event from the backend',
      usageLocation: 'Call from an HTTP handler, middleware, or service',
      usage: `err := sentinelflow.Send(map[string]any{
  "eventType": "authentication",
  "action": "login",
  "outcome": "success",
  "severity": "informational",
  "user": user.ID,
  "message": "User logged in successfully",
})
if err != nil { log.Printf("Sentinel Flow: %v", err) }`
    };
  }
  if (connection.runtime === 'ruby_rails') {
    return {
      helperLabel: 'Create the server-side client',
      helperLocation: 'Paste into app/services/sentinel_flow.rb',
      helper: `require "json"
require "net/http"

class SentinelFlow
  def self.send_event(event)
    uri = URI(ENV.fetch("SENTINEL_FLOW_INGEST_URL"))
    request = Net::HTTP::Post.new(uri)
    request["Content-Type"] = "application/json"
    request["${connection.apiKeyHeader}"] = ENV.fetch("SENTINEL_FLOW_API_KEY")
    request.body = {
      timestamp: Time.now.utc.iso8601,
      source: ENV.fetch("SENTINEL_FLOW_SOURCE")
    }.merge(event).to_json
    response = Net::HTTP.start(uri.hostname, uri.port, use_ssl: uri.scheme == "https") { |http| http.request(request) }
    raise "Sentinel Flow returned #{response.code}" unless response.code.to_i == 202
  end
end`,
      usageLabel: 'Send an event from the backend',
      usageLocation: 'Call from a controller, Active Job, callback, or service',
      usage: `SentinelFlow.send_event(
  eventType: "authentication",
  action: "login",
  outcome: "success",
  severity: "informational",
  user: user.id.to_s,
  message: "User logged in successfully"
)`
    };
  }

  return {
    helperLabel: 'Send a log over standard HTTP',
    helperLocation: 'Run from any backend, server job, shell, or HTTP client',
    helper: `curl --request POST "$SENTINEL_FLOW_INGEST_URL" \\
  --header "content-type: application/json" \\
  --header "${connection.apiKeyHeader}: $SENTINEL_FLOW_API_KEY" \\
  --data "{
    \\"timestamp\\": \\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\\",
    \\"source\\": \\"$SENTINEL_FLOW_SOURCE\\",
    \\"eventType\\": \\"authentication\\",
    \\"action\\": \\"login\\",
    \\"outcome\\": \\"success\\",
    \\"severity\\": \\"informational\\",
    \\"message\\": \\"User logged in successfully\\"
  }"`,
    usageLabel: 'Map your own backend fields',
    usageLocation: 'Send one JSON object per event; timestamp must be ISO 8601',
    usage: `{
  "timestamp": "2026-01-01T00:00:00.000Z",
  "source": "my-backend",
  "eventType": "authentication",
  "action": "login",
  "outcome": "success",
  "severity": "informational",
  "user": "user-123",
  "sourceIp": "203.0.113.10",
  "method": "POST",
  "url": "/login",
  "statusCode": 200,
  "message": "User logged in successfully"
}`
  };
}

async function copyText(value: string): Promise<void> {
  await navigator.clipboard.writeText(value);
}

export function ConnectWebsitePage() {
  const queryClient = useQueryClient();
  const [websiteUrl, setWebsiteUrl] = useState('https://wellnest-mu-ruby.vercel.app/');
  const [hostingProvider, setHostingProvider] = useState<HostingProvider>('vercel');
  const [runtime, setRuntime] = useState<BackendRuntime>('nextjs');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [revealedKeys, setRevealedKeys] = useState<Record<string, string>>({});
  const [copyTarget, setCopyTarget] = useState<CopyTarget>(null);
  const [testResult, setTestResult] = useState<WebsiteConnectionTest | null>(null);
  const [actionError, setActionError] = useState('');

  const connectionsQuery = useQuery({
    queryKey: ['website-connections'],
    queryFn: () => apiV2<WebsiteConnection[]>('/api/v2/website-connections'),
    refetchInterval: 10_000
  });

  useEffect(() => {
    if (!selectedId && connectionsQuery.data?.[0]) setSelectedId(connectionsQuery.data[0].id);
  }, [connectionsQuery.data, selectedId]);

  const selected = useMemo(
    () => connectionsQuery.data?.find((connection) => connection.id === selectedId) ?? null,
    [connectionsQuery.data, selectedId]
  );
  const snippets = selected ? runtimeSnippets(selected) : null;

  const logsQuery = useQuery({
    queryKey: ['website-connection-logs', selectedId],
    queryFn: () => apiV2<WebsiteConnectionLog[]>(`/api/v2/website-connections/${selectedId}/logs?limit=20`),
    enabled: Boolean(selectedId),
    refetchInterval: selected?.active ? 5_000 : false
  });

  const createMutation = useMutation({
    mutationFn: () =>
      apiV2<WebsiteConnection>('/api/v2/website-connections', {
        method: 'POST',
        body: JSON.stringify({ websiteUrl, hostingProvider, runtime })
      }),
    onSuccess: (connection) => {
      if (connection.apiKey) {
        setRevealedKeys((current) => ({ ...current, [connection.id]: connection.apiKey! }));
      }
      setSelectedId(connection.id);
      setTestResult(null);
      setActionError('');
      void queryClient.invalidateQueries({ queryKey: ['website-connections'] });
    },
    onError: (error) => setActionError(error instanceof Error ? error.message : 'Unable to create the connection')
  });

  const metadataMutation = useMutation({
    mutationFn: (update: { id: string; hostingProvider: HostingProvider; runtime: BackendRuntime }) =>
      apiV2<WebsiteConnection>(`/api/v2/website-connections/${update.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ hostingProvider: update.hostingProvider, runtime: update.runtime })
      }),
    onSuccess: () => {
      setActionError('');
      void queryClient.invalidateQueries({ queryKey: ['website-connections'] });
    },
    onError: (error) => setActionError(error instanceof Error ? error.message : 'Unable to update backend details')
  });

  const testMutation = useMutation({
    mutationFn: (id: string) =>
      apiV2<WebsiteConnectionTest>(`/api/v2/website-connections/${id}/test`, { method: 'POST' }),
    onSuccess: (result) => {
      setTestResult(result);
      setActionError('');
      void queryClient.invalidateQueries({ queryKey: ['website-connections'] });
      void queryClient.invalidateQueries({ queryKey: ['website-connection-logs', selectedId] });
    },
    onError: (error) => setActionError(error instanceof Error ? error.message : 'Connection test failed')
  });

  const regenerateMutation = useMutation({
    mutationFn: (id: string) =>
      apiV2<WebsiteConnection>(`/api/v2/website-connections/${id}/regenerate-key`, { method: 'POST' }),
    onSuccess: (connection) => {
      if (connection.apiKey) {
        setRevealedKeys((current) => ({ ...current, [connection.id]: connection.apiKey! }));
      }
      setTestResult(null);
      setActionError('');
      void queryClient.invalidateQueries({ queryKey: ['website-connections'] });
    },
    onError: (error) => setActionError(error instanceof Error ? error.message : 'Unable to regenerate the key')
  });

  const disconnectMutation = useMutation({
    mutationFn: (id: string) =>
      apiV2<{ disconnected: boolean; message: string }>(`/api/v2/website-connections/${id}/disconnect`, {
        method: 'POST'
      }),
    onSuccess: () => {
      if (selectedId) {
        setRevealedKeys((current) => {
          const next = { ...current };
          delete next[selectedId];
          return next;
        });
      }
      setTestResult(null);
      setActionError('');
      void queryClient.invalidateQueries({ queryKey: ['website-connections'] });
    },
    onError: (error) => setActionError(error instanceof Error ? error.message : 'Unable to disconnect the backend')
  });

  async function handleCopy(target: Exclude<CopyTarget, null>, text: string) {
    try {
      await copyText(text);
      setCopyTarget(target);
      window.setTimeout(() => setCopyTarget(null), 1800);
    } catch {
      setActionError('Copy failed. Select the text and copy it manually.');
    }
  }

  function updateSelected(nextProvider: HostingProvider, nextRuntime: BackendRuntime) {
    if (!selected) return;
    metadataMutation.mutate({ id: selected.id, hostingProvider: nextProvider, runtime: nextRuntime });
  }

  const isLocalApi = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?/i.test(API_URL);
  const selectedApiKey = selected ? revealedKeys[selected.id] : undefined;

  return (
    <>
      <div className="topbar connector-topbar">
        <div>
          <p className="eyebrow">Universal HTTP setup assistant</p>
          <h1>Connect Backend</h1>
          <p className="page-description">
            Connect any hosted backend with one secure URL, one API key, and a ready-to-use snippet.
          </p>
        </div>
        <div className="connector-trust-note">
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path d="M12 3 5 6v5c0 4.8 2.9 8 7 10 4.1-2 7-5.2 7-10V6l-7-3Z" />
            <path d="m9 12 2 2 4-5" />
          </svg>
          Keys are stored securely
        </div>
      </div>

      <div className="connector-progress" aria-label="Connection steps">
        <div className="is-current"><span>1</span><strong>Backend</strong><small>Add server details</small></div>
        <i />
        <div className={selected ? 'is-current' : ''}><span>2</span><strong>Install</strong><small>Copy your snippet</small></div>
        <i />
        <div className={selected?.status === 'connected' ? 'is-current' : ''}><span>3</span><strong>Verify</strong><small>Receive a real log</small></div>
      </div>

      {isLocalApi && (
        <div className="connector-notice" role="note">
          <strong>Your Sentinel Flow API is currently local.</strong>
          <span>
            A backend hosted on any external provider cannot reach <code>{API_URL}</code>. Prepare the setup now, then
            publish Sentinel Flow behind HTTPS and update the generated ingestion URL before testing.
          </span>
        </div>
      )}

      {actionError && <div className="error-banner" role="alert">{actionError}</div>}

      <section className="connector-create panel">
        <div className="connector-step-number">01</div>
        <div className="connector-section-copy">
          <p className="eyebrow">Your live application</p>
          <h2>Where is your backend running?</h2>
          <p>Select the host and technology. Sentinel Flow will generate instructions specifically for that setup.</p>
        </div>
        <form
          onSubmit={(event) => {
            event.preventDefault();
            setActionError('');
            createMutation.mutate();
          }}
          className="connector-url-form"
        >
          <div className="connector-select-grid">
            <label>
              <span>Hosting provider</span>
              <select value={hostingProvider} onChange={(event) => setHostingProvider(event.target.value as HostingProvider)}>
                {HOSTING_PROVIDERS.map((provider) => <option key={provider.value} value={provider.value}>{provider.label}</option>)}
              </select>
            </label>
            <label>
              <span>Language / framework</span>
              <select value={runtime} onChange={(event) => setRuntime(event.target.value as BackendRuntime)}>
                {BACKEND_RUNTIMES.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
              </select>
            </label>
          </div>
          <label htmlFor="website-url">Public application URL</label>
          <div className="connector-url-input">
            <input
              id="website-url"
              type="url"
              value={websiteUrl}
              onChange={(event) => setWebsiteUrl(event.target.value)}
              placeholder="https://your-application.com/"
              required
            />
            <button type="submit" disabled={createMutation.isPending}>
              {createMutation.isPending ? 'Generating…' : 'Generate connection'}
            </button>
          </div>
          <small>Example: https://wellnest-mu-ruby.vercel.app/</small>
        </form>
      </section>

      {connectionsQuery.isLoading && <LoadingState label="Loading backend connections…" />}
      {connectionsQuery.error && <ErrorState error={connectionsQuery.error} />}

      {connectionsQuery.data && connectionsQuery.data.length > 0 && (
        <section className="connector-workspace">
          <aside className="connector-list panel">
            <div className="panel-heading">
              <div>
                <p className="eyebrow">Your backends</p>
                <h2>Connections</h2>
              </div>
              <span className="count-pill">{connectionsQuery.data.length}</span>
            </div>
            <div className="connector-list-items">
              {connectionsQuery.data.map((connection) => (
                <button
                  type="button"
                  className={`connector-list-item ${connection.id === selectedId ? 'is-selected' : ''}`}
                  key={connection.id}
                  onClick={() => {
                    setSelectedId(connection.id);
                    setTestResult(null);
                    setActionError('');
                  }}
                >
                  <span className={`connector-status-dot ${connection.status}`} />
                  <span>
                    <strong>{connection.sourceName}</strong>
                    <small>{statusLabel(connection.status)}</small>
                  </span>
                  <svg viewBox="0 0 24 24" aria-hidden="true"><path d="m9 18 6-6-6-6" /></svg>
                </button>
              ))}
            </div>
          </aside>

          {selected && snippets && (
            <div className="connector-detail">
              <section className="panel connector-summary">
                <div>
                  <span className={`connector-status-badge ${selected.status}`}>
                    <i />{statusLabel(selected.status)}
                  </span>
                  <h2>{selected.sourceName}</h2>
                  <a href={selected.websiteUrl} target="_blank" rel="noreferrer">{selected.websiteUrl}</a>
                </div>
                <dl>
                  <div><dt>Platform</dt><dd>{providerLabel(selected.hostingProvider)}</dd></div>
                  <div><dt>Runtime</dt><dd>{runtimeLabel(selected.runtime)}</dd></div>
                  <div><dt>Key</dt><dd><code>{selected.apiKeyPrefix}••••••••</code></dd></div>
                  <div><dt>Last received</dt><dd>{formatDate(selected.lastReceivedAt)}</dd></div>
                </dl>
              </section>

              <section className="panel connector-install">
                <div className="connector-section-heading">
                  <div className="connector-step-number">02</div>
                  <div>
                    <p className="eyebrow">Three quick copies</p>
                    <h2>Install on your backend server</h2>
                    <p>
                      Standard HTTPS works on every cloud, VPS, container host, language, and framework. The secret
                      always stays in backend environment variables—never in browser code.
                    </p>
                  </div>
                </div>

                <div className="connector-config-picker">
                  <label>
                    <span>Hosting provider</span>
                    <select
                      value={selected.hostingProvider}
                      disabled={metadataMutation.isPending}
                      onChange={(event) => updateSelected(event.target.value as HostingProvider, selected.runtime)}
                    >
                      {HOSTING_PROVIDERS.map((provider) => <option key={provider.value} value={provider.value}>{provider.label}</option>)}
                    </select>
                  </label>
                  <label>
                    <span>Language / framework</span>
                    <select
                      value={selected.runtime}
                      disabled={metadataMutation.isPending}
                      onChange={(event) => updateSelected(selected.hostingProvider, event.target.value as BackendRuntime)}
                    >
                      {BACKEND_RUNTIMES.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
                    </select>
                  </label>
                </div>

                {!selectedApiKey && (
                  <div className="connector-key-warning">
                    The secret key is shown only when created or regenerated. Select <strong>Regenerate key</strong> below
                    to get a new copy. The previous key will stop working.
                  </div>
                )}

                <div className="connector-copy-step">
                  <div className="connector-copy-title">
                    <span>1</span>
                    <div><strong>Add the three environment variables</strong><small>{providerGuidance(selected.hostingProvider)}</small></div>
                    <button
                      type="button"
                      className="secondary"
                      onClick={() => void handleCopy('environment', buildEnvironmentSnippet(selected, selectedApiKey))}
                    >
                      {copyTarget === 'environment' ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <pre><code>{buildEnvironmentSnippet(selected, selectedApiKey)}</code></pre>
                </div>

                <div className="connector-copy-step">
                  <div className="connector-copy-title">
                    <span>2</span>
                    <div><strong>{snippets.helperLabel}</strong><small>{snippets.helperLocation}</small></div>
                    <button
                      type="button"
                      className="secondary"
                      onClick={() => void handleCopy('helper', snippets.helper)}
                    >
                      {copyTarget === 'helper' ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <pre><code>{snippets.helper}</code></pre>
                </div>

                <div className="connector-copy-step">
                  <div className="connector-copy-title">
                    <span>3</span>
                    <div><strong>{snippets.usageLabel}</strong><small>{snippets.usageLocation}</small></div>
                    <button
                      type="button"
                      className="secondary"
                      onClick={() => void handleCopy('usage', snippets.usage)}
                    >
                      {copyTarget === 'usage' ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <pre><code>{snippets.usage}</code></pre>
                </div>

                <div className="connector-explanation">
                  <strong>Where exactly does this go?</strong>
                  <ol>
                    <li>Add the variables in <strong>{providerGuidance(selected.hostingProvider)}</strong>, then restart or redeploy.</li>
                    <li>Add the helper to backend-only code at the location shown above.</li>
                    <li>Call it after login, signup, payment, admin changes, or any server event you want to monitor.</li>
                    <li>Trigger that action once, then select Test Connection below. New logs will appear automatically.</li>
                  </ol>
                </div>
              </section>

              <section className="panel connector-test">
                <div className="connector-section-heading">
                  <div className="connector-step-number">03</div>
                  <div>
                    <p className="eyebrow">Final check</p>
                    <h2>Test the connection</h2>
                    <p>Sentinel Flow checks for a real event received through this backend's unique ingestion URL.</p>
                  </div>
                </div>
                <div className="connector-test-actions">
                  <button
                    type="button"
                    disabled={testMutation.isPending || !selected.active}
                    onClick={() => testMutation.mutate(selected.id)}
                  >
                    {testMutation.isPending ? 'Checking…' : 'Test Connection'}
                  </button>
                  <button
                    type="button"
                    className="secondary"
                    disabled={regenerateMutation.isPending}
                    onClick={() => {
                      if (window.confirm('Generate a new key? The previous backend key will stop working immediately.')) {
                        regenerateMutation.mutate(selected.id);
                      }
                    }}
                  >
                    {regenerateMutation.isPending ? 'Regenerating…' : 'Regenerate key'}
                  </button>
                  {selected.active && (
                    <button
                      type="button"
                      className="connector-danger-button"
                      disabled={disconnectMutation.isPending}
                      onClick={() => {
                        if (window.confirm('Disconnect this backend? Its key will stop working immediately.')) {
                          disconnectMutation.mutate(selected.id);
                        }
                      }}
                    >
                      {disconnectMutation.isPending ? 'Disconnecting…' : 'Disconnect'}
                    </button>
                  )}
                </div>

                {testResult && (
                  <div className={`connector-test-result ${testResult.connected ? 'success' : testResult.status}`}>
                    <span>{testResult.connected ? '✓' : '!'}</span>
                    <div>
                      <strong>{testResult.connected ? 'Backend connected' : 'Not connected yet'}</strong>
                      <p>{testResult.message}</p>
                    </div>
                  </div>
                )}

                <details className="connector-help">
                  <summary>Connection not working?</summary>
                  <ul>
                    <li>Confirm your backend was restarted or redeployed after adding the environment variables.</li>
                    <li>Keep the API key in server-side code only; a browser cannot safely store it.</li>
                    <li>Confirm the Sentinel Flow ingestion URL is public HTTPS and is not localhost.</li>
                    <li>Confirm outbound HTTPS requests are allowed by your firewall or hosting provider.</li>
                    <li>Check that the API key has no spaces or quotation marks around it.</li>
                    <li>Trigger the instrumented backend action, wait a few seconds, and test again.</li>
                  </ul>
                </details>
              </section>

              <section className="panel connector-events">
                <div className="panel-heading">
                  <div>
                    <p className="eyebrow">Live confirmation</p>
                    <h2>Incoming backend logs</h2>
                  </div>
                  {logsQuery.isFetching && <span className="live-pill"><i />Checking</span>}
                </div>
                {logsQuery.isLoading && <LoadingState label="Checking for backend logs…" />}
                {logsQuery.error && <ErrorState error={logsQuery.error} />}
                {logsQuery.data?.length === 0 && (
                  <EmptyState label="No logs yet. Install the snippet and trigger a backend action." />
                )}
                {logsQuery.data && logsQuery.data.length > 0 && (
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>Time</th>
                          <th>Event</th>
                          <th>Outcome</th>
                          <th>Message</th>
                        </tr>
                      </thead>
                      <tbody>
                        {logsQuery.data.map((log) => (
                          <tr key={log.id}>
                            <td>{new Date(log.timestamp).toLocaleString()}</td>
                            <td><span className={`severity ${log.severity}`}>{log.eventAction ?? log.eventType ?? 'event'}</span></td>
                            <td>{log.eventOutcome ?? '—'}</td>
                            <td className="message-cell">{log.message ?? 'No message'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </div>
          )}
        </section>
      )}

      {connectionsQuery.data?.length === 0 && (
        <div className="connector-empty">
          <EmptyState label="No backends connected yet. Add your live application details above to begin." />
        </div>
      )}
    </>
  );
}
