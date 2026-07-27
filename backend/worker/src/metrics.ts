import { Counter, Histogram, Registry, collectDefaultMetrics } from 'prom-client';

/** Basic worker metrics (spec §25), exposed at GET /metrics on the same health-check HTTP
 * server (:9100) rather than a second port — one less always-running listener. */
export const registry = new Registry();
collectDefaultMetrics({ register: registry });

export const eventsProcessedTotal = new Counter({
  name: 'siem_worker_events_processed_total',
  help: 'Total events successfully processed through the pipeline',
  registers: [registry]
});

export const parserFailuresTotal = new Counter({
  name: 'siem_worker_parser_failures_total',
  help: 'Total events that failed to parse',
  registers: [registry]
});

export const deadLetterTotal = new Counter({
  name: 'siem_worker_dead_letter_total',
  help: 'Total messages routed to the dead-letter subject/table',
  labelNames: ['stage'] as const,
  registers: [registry]
});

export const alertsCreatedTotal = new Counter({
  name: 'siem_worker_alerts_created_total',
  help: 'Total alerts created by the detection engine',
  labelNames: ['rule_id'] as const,
  registers: [registry]
});

export const detectionDuration = new Histogram({
  name: 'siem_worker_detection_duration_seconds',
  help: 'Time spent running the full detection engine against one event',
  buckets: [0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1],
  registers: [registry]
});
