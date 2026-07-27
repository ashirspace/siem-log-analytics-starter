import { mysqlEnum } from 'drizzle-orm/mysql-core';

export const severityValues = ['informational', 'low', 'medium', 'high', 'critical'] as const;
export const alertStatusValues = [
  'open',
  'acknowledged',
  'investigating',
  'contained',
  'resolved',
  'false_positive',
  'closed',
  'reopened'
] as const;
export const incidentStatusValues = [
  'new',
  'triaged',
  'investigating',
  'contained',
  'recovering',
  'resolved',
  'closed'
] as const;
export const feedbackTypeValues = [
  'true_positive',
  'false_positive',
  'expected_activity',
  'duplicate',
  'needs_more_data'
] as const;
export const roleValues = [
  'super_admin',
  'security_admin',
  'soc_manager',
  'soc_analyst',
  'read_only',
  'integration_service'
] as const;
export const ruleTypeValues = ['pattern', 'threshold', 'correlation', 'sigma'] as const;

export const severityEnum = (name: string) => mysqlEnum(name, severityValues);
export const alertStatusEnum = (name: string) => mysqlEnum(name, alertStatusValues);
export const incidentStatusEnum = (name: string) => mysqlEnum(name, incidentStatusValues);
export const feedbackTypeEnum = (name: string) => mysqlEnum(name, feedbackTypeValues);
export const roleEnum = (name: string) => mysqlEnum(name, roleValues);
export const ruleTypeEnum = (name: string) => mysqlEnum(name, ruleTypeValues);
