import { pgEnum } from 'drizzle-orm/pg-core';

export const severityEnum = pgEnum('severity', ['informational', 'low', 'medium', 'high', 'critical']);

export const alertStatusEnum = pgEnum('alert_status', [
  'open',
  'acknowledged',
  'investigating',
  'contained',
  'resolved',
  'false_positive',
  'closed',
  'reopened'
]);

export const incidentStatusEnum = pgEnum('incident_status', [
  'new',
  'triaged',
  'investigating',
  'contained',
  'recovering',
  'resolved',
  'closed'
]);

export const feedbackTypeEnum = pgEnum('feedback_type', [
  'true_positive',
  'false_positive',
  'expected_activity',
  'duplicate',
  'needs_more_data'
]);

export const roleEnum = pgEnum('role', [
  'super_admin',
  'security_admin',
  'soc_manager',
  'soc_analyst',
  'read_only',
  'integration_service'
]);

export const ruleTypeEnum = pgEnum('rule_type', ['pattern', 'threshold', 'correlation', 'sigma']);
