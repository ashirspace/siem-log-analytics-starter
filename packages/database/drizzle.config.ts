import 'dotenv/config';
import { defineConfig } from 'drizzle-kit';

// Points at the compiled schema (npm run build must run first) rather than the .ts source:
// drizzle-kit's single-file require hook does not resolve this repo's NodeNext-style
// relative imports (`./enums.js` pointing at `enums.ts`), so pointing it at src/schema
// directly fails with MODULE_NOT_FOUND on the second hop. The compiled dist output has no
// such ambiguity since the .js specifiers point at real .js files.
export default defineConfig({
  schema: './dist/schema/index.js',
  out: './migrations',
  dialect: 'postgresql',
  dbCredentials: {
    url: process.env.DATABASE_URL ?? 'postgres://siem:siem@localhost:5432/siem'
  }
});
