import type { Alert, LogEvent, ReportSummary } from './types';

export const API_URL = import.meta.env.VITE_API_URL ?? 'http://localhost:4000';

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(`${API_URL}${path}`, {
    ...options,
    headers: {
      'content-type': 'application/json',
      ...(options?.headers ?? {})
    }
  });
  if (!response.ok) {
    const body = await response.text();
    throw new Error(body || `Request failed: ${response.status}`);
  }
  return response.json() as Promise<T>;
}

export const api = {
  logs: () => request<LogEvent[]>('/api/logs?limit=300'),
  alerts: () => request<Alert[]>('/api/alerts?limit=100'),
  generate: (type: string) => request<{ generated: number }>(`/api/test/generate`, {
    method: 'POST',
    body: JSON.stringify({ type })
  }),
  report: (hours = 24) => request<ReportSummary>('/api/reports/generate', {
    method: 'POST',
    body: JSON.stringify({ hours })
  }),
  updateAlert: (id: string, status: Alert['status']) => request<Alert>(`/api/alerts/${id}`, {
    method: 'PATCH',
    body: JSON.stringify({ status })
  })
};
