export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type ConnectionType = 'direct' | 'third_party' | 'vpn' | 'proxy' | 'tor' | 'bot' | 'unknown';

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
  connectionType: ConnectionType;
  country?: string;
  region?: string;
  city?: string;
  geoAccuracyRadiusKm?: number;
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
