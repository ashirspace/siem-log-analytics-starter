import 'dotenv/config';
import { createLogger } from '@siem/logger';
import { migrate } from 'drizzle-orm/postgres-js/migrator';
import { drizzle } from 'drizzle-orm/postgres-js';
import postgres from 'postgres';

const logger = createLogger({ service: 'db-migrate' });

async function main(): Promise<void> {
  const url = process.env.DATABASE_URL;
  if (!url) throw new Error('DATABASE_URL is required to run migrations');
  const sql = postgres(url, { max: 1 });
  const db = drizzle(sql);
  logger.info({ url: url.replace(/:[^:@]*@/, ':***@') }, 'Running Postgres migrations');
  await migrate(db, { migrationsFolder: new URL('../migrations', import.meta.url).pathname });
  await sql.end();
  logger.info('Migrations complete');
}

main().catch((error) => {
  logger.error({ err: error }, 'Migration failed');
  process.exit(1);
});
