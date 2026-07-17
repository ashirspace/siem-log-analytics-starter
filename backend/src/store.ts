import fs from 'node:fs';
import path from 'node:path';
import type { Alert, Incident, LogEvent } from './types.js';

const MAX_EVENTS_IN_MEMORY = 10_000;
const MAX_ALERTS_IN_MEMORY = 2_000;

export class Store {
  private readonly dataDir: string;
  private readonly eventsFile: string;
  private readonly alertsFile: string;
  private readonly incidentsFile: string;

  events: LogEvent[] = [];
  alerts: Alert[] = [];
  incidents: Incident[] = [];

  constructor(dataDir: string) {
    this.dataDir = path.resolve(dataDir);
    this.eventsFile = path.join(this.dataDir, 'events.ndjson');
    this.alertsFile = path.join(this.dataDir, 'alerts.ndjson');
    this.incidentsFile = path.join(this.dataDir, 'incidents.ndjson');
    fs.mkdirSync(this.dataDir, { recursive: true });
    this.events = this.loadNdjson<LogEvent>(this.eventsFile).slice(-MAX_EVENTS_IN_MEMORY);
    this.alerts = this.loadNdjson<Alert>(this.alertsFile).slice(-MAX_ALERTS_IN_MEMORY);
    this.incidents = this.loadNdjson<Incident>(this.incidentsFile).slice(-MAX_ALERTS_IN_MEMORY);
  }

  private loadNdjson<T>(file: string): T[] {
    if (!fs.existsSync(file)) return [];
    try {
      return fs
        .readFileSync(file, 'utf8')
        .split('\n')
        .filter(Boolean)
        .map((line) => JSON.parse(line) as T);
    } catch (error) {
      console.error(`Failed to load ${file}:`, error);
      return [];
    }
  }

  private append(file: string, value: unknown): void {
    fs.appendFileSync(file, `${JSON.stringify(value)}\n`, 'utf8');
  }

  addEvent(event: LogEvent): void {
    this.events.push(event);
    if (this.events.length > MAX_EVENTS_IN_MEMORY) this.events.shift();
    this.append(this.eventsFile, event);
  }

  addAlert(alert: Alert): void {
    this.alerts.push(alert);
    if (this.alerts.length > MAX_ALERTS_IN_MEMORY) this.alerts.shift();
    this.append(this.alertsFile, alert);
  }

  addIncident(incident: Incident): void {
    this.incidents.push(incident);
    if (this.incidents.length > MAX_ALERTS_IN_MEMORY) this.incidents.shift();
    this.append(this.incidentsFile, incident);
  }

  updateAlert(id: string, patch: Partial<Alert>): Alert | undefined {
    const alert = this.alerts.find((item) => item.id === id);
    if (!alert) return undefined;
    Object.assign(alert, patch, { updatedAt: new Date().toISOString() });
    this.append(this.alertsFile, { ...alert, _recordType: 'update' });
    return alert;
  }
}
