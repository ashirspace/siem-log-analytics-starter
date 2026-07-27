import { randomUUID } from 'node:crypto';
import { boolean, datetime, int, json, mysqlTable, text, varchar } from 'drizzle-orm/mysql-core';
import { roleEnum } from './enums.js';

const idColumn = (name: string) => varchar(name, { length: 36 }).$defaultFn(() => randomUUID());
const dateColumn = (name: string) => datetime(name, { mode: 'date', fsp: 3 });

export const tenants = mysqlTable('tenants', {
  id: idColumn('id').primaryKey(),
  name: varchar('name', { length: 255 }).notNull(),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});

export const organizations = mysqlTable('organizations', {
  id: idColumn('id').primaryKey(),
  tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
  name: varchar('name', { length: 255 }).notNull(),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});

export const users = mysqlTable('users', {
  id: idColumn('id').primaryKey(),
  tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
  email: varchar('email', { length: 320 }).notNull().unique(),
  passwordHash: text('password_hash').notNull(),
  role: roleEnum('role').notNull().default('soc_analyst'),
  displayName: varchar('display_name', { length: 255 }),
  active: boolean('active').notNull().default(true),
  failedLoginAttempts: int('failed_login_attempts').notNull().default(0),
  lockedUntil: dateColumn('locked_until'),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date()),
  updatedAt: dateColumn('updated_at').notNull().$defaultFn(() => new Date())
});

export const refreshTokens = mysqlTable('refresh_tokens', {
  id: idColumn('id').primaryKey(),
  userId: varchar('user_id', { length: 36 }).notNull().references(() => users.id),
  tokenHash: varchar('token_hash', { length: 128 }).notNull().unique(),
  rotatedFrom: varchar('rotated_from', { length: 36 }),
  revokedAt: dateColumn('revoked_at'),
  expiresAt: dateColumn('expires_at').notNull(),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});

export const apiKeys = mysqlTable('api_keys', {
  id: idColumn('id').primaryKey(),
  tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
  name: varchar('name', { length: 255 }).notNull(),
  keyHash: varchar('key_hash', { length: 128 }).notNull().unique(),
  scopes: json('scopes').$type<string[]>().notNull().$defaultFn(() => []),
  active: boolean('active').notNull().default(true),
  lastUsedAt: dateColumn('last_used_at'),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});
