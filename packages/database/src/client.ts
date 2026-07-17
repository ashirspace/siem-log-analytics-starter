import { loadConfig } from '@siem/config';
import { drizzle } from 'drizzle-orm/postgres-js';
import postgres from 'postgres';
import * as schemaDef from './schema/index.js';

let sqlClient: ReturnType<typeof postgres> | undefined;
let db: ReturnType<typeof drizzle<typeof schemaDef>> | undefined;

export function getDb() {
  if (db) return db;
  const config = loadConfig();
  sqlClient = postgres(config.DATABASE_URL, { max: 10 });
  db = drizzle(sqlClient, { schema: schemaDef });
  return db;
}

export async function closeDb(): Promise<void> {
  await sqlClient?.end();
  sqlClient = undefined;
  db = undefined;
}

export type Database = ReturnType<typeof getDb>;
export { schemaDef as schema };
