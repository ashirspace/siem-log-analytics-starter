export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type ConnectionType = 'direct' | 'third_party' | 'vpn' | 'proxy' | 'tor' | 'bot' | 'unknown';

export interface LogEvent {
  id: string;
  timestamp: string;
  source: string;
  sourceType: string;
  host?: string;
  service?: string;
  environment?: string;
  severity: Severity;
  eventType: string;
  action?: string;
  outcome?: string;
  user?: string;
  sourceIp?: string;
  connectionType: ConnectionType;
  country?: string;
  region?: string;
  city?: string;
  geoAccuracyRadiusKm?: number;
  statusCode?: number;
  url?: string;
  message: string;
}

export interface Alert {
  id: string;
  createdAt: string;
  ruleId: string;
  title: string;
  description: string;
  severity: Severity;
  status: 'open' | 'acknowledged' | 'closed';
  riskScore: number;
  mitreTactics: string[];
  mitreTechniques: string[];
  sourceIp?: string;
  user?: string;
  host?: string;
  count: number;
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
