import { useQuery } from '@tanstack/react-query';
import { apiV2 } from '../lib/apiClient';
import { ErrorState, LoadingState } from '../components/StateViews';

interface DependencyHealth {
  status: string;
  mysql: { status: string; latencyMs: number };
  nats: { status: string; pendingMessages: number | null };
  worker: { status: string; lastProcessedAt: string | null };
  n8n: { status: string; lastDeliveredAt: string | null; pending: number; failed: number };
  retention: { status: string; lastSuccessfulRun: string | null; lastError: string | null };
  deadLetter: { count: number };
  disk: { usagePercent: number | null };
  checkedAt: string;
}

const recovery: Record<string, string> = {
  mysql: 'Run ./scripts/siemctl reconnect. If MySQL remains unhealthy, check disk space and `siemctl logs mysql`.',
  nats: 'Run ./scripts/siemctl reconnect. NATS data is preserved; do not delete its volume.',
  worker: 'Check `./scripts/siemctl logs worker`, then restart the worker after MySQL and NATS are healthy.',
  n8n: 'Confirm the webhook is active and its secret matches, then inspect pending outbox rows.',
  retention: 'Run `./scripts/siemctl retention dry-run`, correct the reported partition error, then run retention.',
  disk: 'Free space or extend the server disk before restarting ingestion.'
};

function badge(status: string) {
  const level = status === 'healthy' ? 'info' : status === 'disabled' || status === 'waiting' ? 'low' : status === 'degraded' ? 'medium' : 'critical';
  return <span className={`severity ${level}`}>{status}</span>;
}

export function SystemHealthPage() {
  const { data, error, isLoading } = useQuery({
    queryKey: ['system-health'],
    queryFn: () => apiV2<DependencyHealth>('/health/dependencies'),
    refetchInterval: 15_000
  });

  if (isLoading) return <LoadingState label="Checking system health…" />;
  if (error) return <ErrorState error={error} />;
  if (!data) return null;

  const services = [
    { name: 'MySQL', key: 'mysql', status: data.mysql.status, detail: `${data.mysql.latencyMs} ms` },
    { name: 'NATS JetStream', key: 'nats', status: data.nats.status, detail: data.nats.pendingMessages ?? 'backlog unavailable' },
    { name: 'Pipeline worker', key: 'worker', status: data.worker.status, detail: data.worker.lastProcessedAt ? `Last event ${new Date(data.worker.lastProcessedAt).toLocaleString()}` : 'Waiting for first event' },
    { name: 'n8n automation', key: 'n8n', status: data.n8n.status, detail: `${data.n8n.pending} pending · ${data.n8n.failed} failed` },
    { name: '72-hour retention', key: 'retention', status: data.retention.status, detail: data.retention.lastSuccessfulRun ? new Date(data.retention.lastSuccessfulRun).toLocaleString() : 'No successful run yet' },
    { name: 'Server disk', key: 'disk', status: (data.disk.usagePercent ?? 0) >= 85 ? 'degraded' : 'healthy', detail: data.disk.usagePercent === null ? 'Unavailable' : `${data.disk.usagePercent}% used` }
  ];

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">Operations</p>
          <h1>System Health</h1>
          <p className="page-description">Service state, useful error context, and the safest recovery action.</p>
        </div>
      </div>
      <div className="metric-grid">
        <div className="metric"><p>Overall</p><strong>{badge(data.status)}</strong><span>Checked {new Date(data.checkedAt).toLocaleTimeString()}</span></div>
        <div className="metric"><p>Dead-letter events</p><strong>{data.deadLetter.count}</strong><span>Review parser and validation failures</span></div>
        <div className="metric"><p>Outbox pending</p><strong>{data.n8n.pending}</strong><span>Automatic retry is enabled</span></div>
        <div className="metric"><p>Disk usage</p><strong>{data.disk.usagePercent ?? '—'}{data.disk.usagePercent !== null ? '%' : ''}</strong><span>Investigate above 85%</span></div>
      </div>
      <div className="table-wrap panel">
        <table>
          <thead><tr><th>Service</th><th>Status</th><th>Last checked / latency</th><th>Error</th><th>Recovery instructions</th></tr></thead>
          <tbody>
            {services.map((service) => (
              <tr key={service.key}>
                <td><strong>{service.name}</strong></td>
                <td>{badge(service.status)}</td>
                <td>{String(service.detail)}</td>
                <td>{service.key === 'retention' ? data.retention.lastError ?? '—' : '—'}</td>
                <td>{service.status === 'healthy' || service.status === 'disabled' ? 'No action required.' : recovery[service.key]}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
