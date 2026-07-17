import type { NextFunction, Request, Response } from 'express';
import type express from 'express';
import { Counter, Histogram, Gauge, Registry, collectDefaultMetrics } from 'prom-client';

/**
 * Basic application metrics exposed at GET /metrics regardless of whether
 * PROMETHEUS_ENABLED/Grafana are running (spec §25: "must expose basic application metrics
 * without requiring Grafana"). Scraping is opt-in — nothing polls this endpoint unless the
 * `observability` profile's Prometheus container is started — but the endpoint itself costs
 * nothing to leave present.
 */
export const registry = new Registry();
collectDefaultMetrics({ register: registry });

export const httpRequestsTotal = new Counter({
  name: 'siem_api_http_requests_total',
  help: 'Total HTTP requests handled by the API',
  labelNames: ['method', 'route', 'status'] as const,
  registers: [registry]
});

export const httpRequestDuration = new Histogram({
  name: 'siem_api_http_request_duration_seconds',
  help: 'HTTP request duration in seconds',
  labelNames: ['method', 'route', 'status'] as const,
  buckets: [0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5],
  registers: [registry]
});

export const websocketConnections = new Gauge({
  name: 'siem_api_websocket_connections',
  help: 'Currently connected Socket.IO clients',
  registers: [registry]
});

export const authFailuresTotal = new Counter({
  name: 'siem_api_auth_failures_total',
  help: 'Total failed login attempts',
  registers: [registry]
});

export function metricsMiddleware(req: Request, res: Response, next: NextFunction): void {
  const start = process.hrtime.bigint();
  res.on('finish', () => {
    const durationSeconds = Number(process.hrtime.bigint() - start) / 1e9;
    const route = req.route?.path ? req.baseUrl + req.route.path : req.path;
    const labels = { method: req.method, route, status: String(res.statusCode) };
    httpRequestsTotal.inc(labels);
    httpRequestDuration.observe(labels, durationSeconds);
  });
  next();
}

export function registerMetricsRoute(app: express.Express): void {
  app.get('/metrics', async (_req, res) => {
    res.setHeader('content-type', registry.contentType);
    res.send(await registry.metrics());
  });
}
