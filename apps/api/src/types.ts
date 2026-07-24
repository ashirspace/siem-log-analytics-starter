export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface AccessAnalysis {
  channel: 'browser' | 'automated-script' | 'third-party-app' | 'api-client' | 'unknown';
  networkType: 'internal' | 'public' | 'vpn' | 'proxy' | 'tor' | 'hosting' | 'unknown';
  provider?: string | null;
  isVpn: boolean;
  isProxy: boolean;
  isTor: boolean;
  isHosting: boolean;
}

export interface ClientAnalysis {
  type: 'browser' | 'automation' | 'third-party-app' | 'api-client' | 'unknown';
  name?: string | null;
  clientId?: string | null;
  authType?: string | null;
}

export interface AttackAnalysis {
  method?: string | null;
  technique?: string | null;
  initialAccess: 'not-achieved' | 'attempted' | 'possible' | 'confirmed' | 'unknown';
  confidence: number;
  evidence: string[];
}

export interface LogEvent {
  id: string;
  timestamp: string;
  receivedAt: string;
  source: string;
  sourceType: string;
  host?: string;
  service?: string;
  environment?: string;
  severity: Severity;
  eventType: string;
  action?: string;
  outcome?: 'success' | 'failure' | 'unknown';
  user?: string;
  sourceIp?: string;
  destinationIp?: string;
  country?: string;
  region?: string;
  userAgent?: string;
  httpMethod?: string;
  httpPath?: string;
  access?: AccessAnalysis;
  client?: ClientAnalysis;
  attack?: AttackAnalysis;
  processName?: string;
  statusCode?: number;
  url?: string;
  message: string;
  raw?: unknown;
  tags: string[];
}

export interface Alert {
  id: string;
  createdAt: string;
  updatedAt: string;
  ruleId: string;
  title: string;
  description: string;
  severity: Severity;
  status: 'open' | 'acknowledged' | 'closed';
  riskScore: number;
  mitreTactics: string[];
  mitreTechniques: string[];
  eventIds: string[];
  sourceIp?: string;
  user?: string;
  host?: string;
  count: number;
}

export interface Incident {
  id: string;
  createdAt: string;
  alertId: string;
  title: string;
  priority: Severity;
  status: 'new' | 'investigating' | 'resolved';
  owner?: string;
  notes?: string;
}

export interface ReportSummary {
  generatedAt: string;
  windowHours: number;
  from: string;
  to: string;
  totalEvents: number;
  totalAlerts: number;
  openAlerts: number;
  criticalAlerts: number;
  severityCounts: Record<Severity, number>;
  topSources: Array<{ name: string; count: number }>;
  topSourceIps: Array<{ name: string; count: number }>;
  topRules: Array<{ name: string; count: number }>;
  recommendations: string[];
  executiveSummary: string;
}
