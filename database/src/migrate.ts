import { fileURLToPath } from 'node:url';
import { createLogger } from '@siem/logger';
import { config as loadEnv } from 'dotenv';
import { drizzle } from 'drizzle-orm/mysql2';
import { migrate } from 'drizzle-orm/mysql2/migrator';
import mysql from 'mysql2/promise';

loadEnv({ path: fileURLToPath(new URL('../../../.env', import.meta.url)) });

const logger = createLogger({ service: 'db-migrate' });

async function main(): Promise<void> {
  const url = process.env.DATABASE_URL;
  if (!url) throw new Error('DATABASE_URL is required to run migrations');
  const client = mysql.createPool({ uri: url, connectionLimit: 1, timezone: 'Z', multipleStatements: true });
  const db = drizzle(client);
  logger.info({ url: url.replace(/:[^:@]*@/, ':***@') }, 'Running MySQL migrations');
  await migrate(db, { migrationsFolder: new URL('../migrations', import.meta.url).pathname });
  await client.end();
  logger.info('Migrations complete');
}

main().catch((error) => {
  logger.error({ err: error }, 'Migration failed');
  process.exit(1);
});
