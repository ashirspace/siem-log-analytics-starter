export type SeverityV2 = 'informational' | 'low' | 'medium' | 'high' | 'critical';

export type AlertStatus =
  | 'open'
  | 'acknowledged'
  | 'investigating'
  | 'contained'
  | 'resolved'
  | 'false_positive'
  | 'closed'
  | 'reopened';

export interface AlertV2 {
  id: string;
  tenantId: string;
  ruleId: string;
  ruleVersion: number;
  title: string;
  explanation: string;
  severity: SeverityV2;
  confidence: number;
  riskScore: number;
  status: AlertStatus;
  sourceIp: string | null;
  destinationIp: string | null;
  userName: string | null;
  hostName: string | null;
  firstSeen: string;
  lastSeen: string;
  eventCount: number;
  mitreTactics: string[];
  mitreTechniques: string[];
  assigneeId: string | null;
  tags: string[];
  recommendedActions: string[];
  dedupeKey: string;
  createdAt: string;
  updatedAt: string;
}

export interface AlertDetailV2 extends AlertV2 {
  events: InvestigationEvent[];
  evidence: Array<{ id: string; originalEventId: string | null; eventTimestamp: string; eventSnapshot: Record<string, unknown>; createdAt: string }>;
  automation: Array<{ id: string; status: string; attemptCount: number; lastError: string | null; deliveredAt: string | null }>;
  comments: Array<{ id: string; authorId: string | null; body: string; createdAt: string }>;
  statusHistory: Array<{ id: string; fromStatus: AlertStatus | null; toStatus: AlertStatus; reason: string | null; createdAt: string }>;
}

export type InvestigationConnectionType = 'direct' | 'third_party' | 'vpn' | 'proxy' | 'tor' | 'bot' | 'unknown';

export interface InvestigationEventDocument {
  source: string;
  sourceType: string;
  integration: string | null;
  host: {
    name: string | null;
    ip: string[];
    environment: string | null;
    criticality: string | null;
    owner: string | null;
    businessService: string | null;
    publicFacing: boolean;
  };
  user: {
    id: string | null;
    name: string | null;
    domain: string | null;
    department: string | null;
    role: string | null;
    privileged: boolean;
    accountStatus: string | null;
  };
  network: {
    sourceIp: string | null;
    destinationIp: string | null;
    destinationPort: number | null;
    protocol: string | null;
    connectionType: InvestigationConnectionType | null;
  };
  http: {
    method: string | null;
    url: string | null;
    path: string | null;
    statusCode: number | null;
    userAgent: string | null;
  };
  process: { name: string | null; commandLine: string | null };
  event: {
    type: string | null;
    action: string | null;
    outcome: string | null;
    code: string | null;
    severity: SeverityV2;
    riskScore: number;
  };
  geo: {
    country: string | null;
    region: string | null;
    city: string | null;
    accuracyRadiusKm: number | null;
  };
  threat: {
    reputation: 'unknown' | 'benign' | 'suspicious' | 'malicious';
    confidence: number;
    matches: string[];
  };
  labels: Record<string, string>;
  tags: string[];
  traceId: string | null;
  requestId: string | null;
}

export interface InvestigationEvent {
  linkId?: string;
  eventId: string;
  timestamp: string;
  source: string;
  sourceType: string;
  hostName: string | null;
  sourceIp: string | null;
  destinationIp: string | null;
  userName: string | null;
  eventType: string | null;
  eventAction: string | null;
  eventOutcome: string | null;
  severity: SeverityV2;
  riskScore: number;
  httpStatusCode: number | null;
  httpMethod: string | null;
  message: string | null;
  document: InvestigationEventDocument;
}

export interface RuleV2 {
  id: string;
  ruleKey: string;
  name: string;
  description: string;
  ruleType: string;
  severity: SeverityV2;
  confidence: number;
  enabled: boolean;
  currentVersion: number;
  suppressionWindowSeconds: number;
  mitreTactics: string[];
  mitreTechniques: string[];
  falsePositiveGuidance: string | null;
  recommendedAction: string | null;
}

export type RuleVersionStatus = 'pending' | 'approved' | 'rejected';

export interface RuleEditableFields {
  enabled?: boolean;
  severity?: SeverityV2;
  confidence?: number;
  suppressionWindowSeconds?: number;
  description?: string;
  falsePositiveGuidance?: string;
  recommendedAction?: string;
}

export interface RuleVersionEntry {
  id: string;
  ruleId: string;
  version: number;
  definition: { changes: RuleEditableFields; proposedBy: string };
  status: RuleVersionStatus;
  approvedBy: string | null;
  createdAt: string;
}

export interface SourceV2 {
  id: string;
  name: string;
  sourceType: string;
  integration: string | null;
  parserName: string;
  enabled: boolean;
  status: string;
  health: 'healthy' | 'delayed' | 'disconnected' | 'disabled';
  lastSeenAt: string | null;
  lastEventAt: string | null;
  lastError: string | null;
  eventsReceived: number;
  eventsRejected: number;
  ingestionEndpoint: string;
  silenceThresholdMinutes: number;
  silent: boolean;
}

export interface OverviewData {
  totalEvents: number;
  eventsLastHour: number;
  eventsLast24Hours: number;
  logsPerMinute: number;
  eventsPerSecondLastHour: number;
  openAlerts: number;
  criticalAlerts: number;
  connectedSources: number;
  disconnectedSources: number;
  alertsBySeverity: Array<{ severity: SeverityV2; value: number }>;
  topRules: Array<{ ruleKey: string; name: string; value: number }>;
  recentCriticalAlerts: AlertV2[];
  sourceHealth: SourceV2[];
  generatedAt: string;
}

export type ConnectorType = 'http_pull' | 'webhook';
export type ConnectorHealth = 'healthy' | 'degraded' | 'failing' | 'disabled' | 'never_run';
export type ConnectorAuthType = 'none' | 'api_key_header' | 'bearer_token' | 'basic_auth' | 'custom_headers';
export type ConnectorPaginationType = 'none' | 'cursor' | 'page_number' | 'next_url' | 'timestamp';

export interface ConnectorV2 {
  id: string;
  tenantId: string;
  name: string;
  description: string | null;
  connectorType: ConnectorType;
  source: string;
  sourceType: string;
  enabled: boolean;
  status: ConnectorHealth;
  baseUrl: string | null;
  httpMethod: 'GET' | 'POST';
  authenticationType: ConnectorAuthType;
  credentialReference: string | null;
  credentialConfigured: boolean;
  authenticationConfig: Record<string, unknown>;
  headers: Record<string, string>;
  queryParameters: Record<string, string>;
  requestBody: unknown;
  pollingIntervalSeconds: number;
  timeoutMs: number;
  eventsPath: string | null;
  paginationType: ConnectorPaginationType;
  paginationParameter: string | null;
  nextCursorPath: string | null;
  nextUrlPath: string | null;
  timestampParameter: string | null;
  parserOverride: string | null;
  lastCursor: string | null;
  lastRunAt: string | null;
  lastSuccessAt: string | null;
  lastFailureAt: string | null;
  lastEventAt: string | null;
  consecutiveFailures: number;
  eventsReceived: number;
  maxEventsPerRun: number;
  maxPagesPerRun: number;
  allowPrivateNetworks: boolean;
  webhookSignatureHeader: string | null;
  ipAllowlist: string[];
  nextScheduledRun: string | null;
  webhookUrl: string | null;
  createdAt: string;
  updatedAt: string;
  latestRun?: ConnectorRun | null;
}

export interface ConnectorRun {
  id: string;
  connectorId: string;
  triggerType: 'scheduled' | 'manual' | 'test' | 'webhook';
  status: 'running' | 'success' | 'partial' | 'failed';
  startedAt: string;
  completedAt: string | null;
  eventsFetched: number;
  eventsPublished: number;
  eventsSkipped: number;
  requestCount: number;
  responseStatus: number | null;
  nextCursor: string | null;
  errorCode: string | null;
  errorMessage: string | null;
  durationMs: number | null;
}
