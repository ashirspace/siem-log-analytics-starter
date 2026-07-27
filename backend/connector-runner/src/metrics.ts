import { Counter, Gauge, Histogram, Registry, collectDefaultMetrics } from 'prom-client';
import type { ConnectorMetricRecorder, ConnectorTrigger } from '@siem/connectors';

export const registry = new Registry();
collectDefaultMetrics({ register: registry });

const runsTotal = new Counter({
  name: 'siem_connector_runs_total',
  help: 'Connector runs by trigger and outcome',
  labelNames: ['trigger', 'outcome'] as const,
  registers: [registry]
});
const runFailuresTotal = new Counter({
  name: 'siem_connector_run_failures_total',
  help: 'Failed connector runs by trigger',
  labelNames: ['trigger'] as const,
  registers: [registry]
});
const eventsFetchedTotal = new Counter({
  name: 'siem_connector_events_fetched_total',
  help: 'Events fetched by connector runs',
  registers: [registry]
});
const eventsPublishedTotal = new Counter({
  name: 'siem_connector_events_published_total',
  help: 'Events published by connector runs',
  registers: [registry]
});
const requestDuration = new Histogram({
  name: 'siem_connector_request_duration_seconds',
  help: 'External connector HTTP request duration',
  buckets: [0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60],
  registers: [registry]
});
const runDuration = new Histogram({
  name: 'siem_connector_run_duration_seconds',
  help: 'End-to-end connector run duration',
  labelNames: ['trigger', 'outcome'] as const,
  buckets: [0.1, 0.5, 1, 2.5, 5, 10, 30, 60, 300],
  registers: [registry]
});
const lastSuccess = new Gauge({
  name: 'siem_connector_last_success_timestamp',
  help: 'Unix timestamp of the most recent successful connector run',
  registers: [registry]
});
const consecutiveFailures = new Gauge({
  name: 'siem_connector_consecutive_failures',
  help: 'Consecutive failures observed on the most recently updated connector',
  registers: [registry]
});
const healthState = new Gauge({
  name: 'siem_connector_health_state',
  help: 'Most recently observed connector health state',
  labelNames: ['status'] as const,
  registers: [registry]
});

export const connectorMetrics: ConnectorMetricRecorder = {
  runStarted(trigger: ConnectorTrigger) {
    runsTotal.inc({ trigger, outcome: 'started' });
  },
  runCompleted(trigger, outcome, durationSeconds) {
    runsTotal.inc({ trigger, outcome });
    if (outcome === 'failed') runFailuresTotal.inc({ trigger });
    runDuration.observe({ trigger, outcome }, durationSeconds);
  },
  eventsFetched(count) {
    eventsFetchedTotal.inc(count);
  },
  eventsPublished(count) {
    eventsPublishedTotal.inc(count);
  },
  requestCompleted(durationSeconds) {
    requestDuration.observe(durationSeconds);
  },
  connectorHealth(status, failures, successAt) {
    healthState.set({ status }, 1);
    consecutiveFailures.set(failures);
    if (successAt) lastSuccess.set(successAt.getTime() / 1000);
  }
};
