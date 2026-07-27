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
  feedback: Array<{ id: string; feedbackType: string; reason: string | null; createdAt: string }>;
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

export type IncidentStatus = 'new' | 'triaged' | 'investigating' | 'contained' | 'recovering' | 'resolved' | 'closed';

export interface IncidentV2 {
  id: string;
  tenantId: string;
  title: string;
  priority: SeverityV2;
  status: IncidentStatus;
  ownerId: string | null;
  notes: string | null;
  slaDueAt: string | null;
  createdAt: string;
  updatedAt: string;
  closedAt: string | null;
}

export interface IncidentDetailV2 extends IncidentV2 {
  alertLinks: Array<{ id: string; alertId: string }>;
  comments: Array<{ id: string; authorId: string | null; body: string; createdAt: string }>;
  evidence: Array<{ id: string; kind: string; reference: string; description: string | null; createdAt: string }>;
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

export type WebsiteConnectionStatus = 'connected' | 'awaiting_logs' | 'disconnected';
export type HostingProvider =
  | 'aws'
  | 'azure'
  | 'google_cloud'
  | 'vercel'
  | 'render'
  | 'railway'
  | 'hostinger'
  | 'digitalocean'
  | 'vps'
  | 'docker'
  | 'other';
export type BackendRuntime =
  | 'universal'
  | 'node'
  | 'nextjs'
  | 'python'
  | 'django_flask'
  | 'php'
  | 'laravel'
  | 'java'
  | 'spring_boot'
  | 'dotnet'
  | 'go'
  | 'ruby_rails';

export interface WebsiteConnection {
  id: string;
  websiteUrl: string;
  sourceName: string;
  hostingProvider: HostingProvider;
  runtime: BackendRuntime;
  apiKeyPrefix: string;
  active: boolean;
  status: WebsiteConnectionStatus;
  ingestionPath: string;
  apiKeyHeader: string;
  verificationStartedAt: string;
  lastReceivedAt: string | null;
  lastTestedAt: string | null;
  disconnectedAt: string | null;
  createdAt: string;
  updatedAt: string;
  apiKey?: string;
  message?: string;
}

export interface WebsiteConnectionTest {
  connected: boolean;
  status: WebsiteConnectionStatus | 'processing';
  message: string;
  lastEvent?: {
    id: string;
    timestamp: string;
    receivedAt: string;
    message: string | null;
  };
}

export interface WebsiteConnectionLog {
  id: string;
  timestamp: string;
  severity: SeverityV2;
  eventType: string | null;
  eventAction: string | null;
  eventOutcome: string | null;
  sourceIp: string | null;
  userName: string | null;
  message: string | null;
}

export interface AuditLogEntry {
  id: string;
  actorId: string | null;
  actorType: string;
  action: string;
  targetType: string | null;
  targetId: string | null;
  metadata: Record<string, unknown>;
  createdAt: string;
}

export type FeedbackType = 'true_positive' | 'false_positive' | 'expected_activity' | 'duplicate' | 'needs_more_data';

export interface FeedbackHistoryEntry {
  id: string;
  feedbackType: FeedbackType;
  reason: string | null;
  createdAt: string;
  alertId: string;
  alertTitle: string;
  alertSeverity: SeverityV2;
  ruleId: string;
  ruleKey: string;
  ruleName: string;
  analystEmail: string | null;
}

export type TuningRecommendationStatus = 'pending' | 'approved' | 'rejected';

export interface TuningRecommendationEntry {
  id: string;
  recommendationType: string;
  rationale: string;
  status: TuningRecommendationStatus;
  createdAt: string;
  ruleId: string;
  ruleKey: string;
  ruleName: string;
  reviewerEmail: string | null;
}

export type UserRole = 'super_admin' | 'security_admin' | 'soc_manager' | 'soc_analyst' | 'read_only' | 'integration_service';

export interface UserAccount {
  id: string;
  email: string;
  role: UserRole;
  displayName: string | null;
  active: boolean;
  createdAt: string;
  updatedAt: string;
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

export interface SocSummaryReport {
  generatedAt: string;
  windowHours: number;
  from: string;
  to: string;
  totalEvents: number;
  totalAlerts: number;
  openAlerts: number;
  criticalAlerts: number;
  openIncidents: number;
  topSourceIps: Array<{ name: string; count: number }>;
  topUsers: Array<{ name: string; count: number }>;
  topHosts: Array<{ name: string; count: number }>;
  topRules: Array<{ name: string; count: number }>;
  mitreTactics: Array<{ name: string; count: number }>;
  sourceHealth: Array<{ name: string; silent: boolean }>;
  recommendations: string[];
  executiveSummary: string;
}
