import { loadConfig } from '@siem/config';
import { drizzle } from 'drizzle-orm/mysql2';
import mysql from 'mysql2/promise';
import * as schemaDef from './schema/index.js';

let sqlClient: mysql.Pool | undefined;

function createDatabase(client: mysql.Pool) {
  return drizzle(client, { schema: schemaDef, mode: 'default' });
}

let db: ReturnType<typeof createDatabase> | undefined;

export function getDb() {
  if (db) return db;
  const config = loadConfig();
  sqlClient = mysql.createPool({
    uri: config.DATABASE_URL,
    connectionLimit: 10,
    timezone: 'Z',
    decimalNumbers: true
  });
  db = createDatabase(sqlClient);
  return db;
}

export async function closeDb(): Promise<void> {
  await sqlClient?.end();
  sqlClient = undefined;
  db = undefined;
}

export type Database = ReturnType<typeof getDb>;
export { schemaDef as schema };
