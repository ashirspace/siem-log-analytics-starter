import type { Database } from '@siem/database';
import { MySqlCorrelationProvider } from './mysql-correlation.js';
import type { CorrelationProvider } from './types.js';

/** The production pilot deliberately uses MySQL for durable correlation state. */
export function createCorrelationProvider(db: Database): CorrelationProvider {
  return new MySqlCorrelationProvider(db);
}
