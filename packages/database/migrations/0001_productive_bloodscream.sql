DROP INDEX IF EXISTS "events_fingerprint_idx";--> statement-breakpoint
ALTER TABLE "events" ALTER COLUMN "redacted" DROP DEFAULT;--> statement-breakpoint
ALTER TABLE "events" ALTER COLUMN "redacted" SET DATA TYPE boolean USING "redacted"::boolean;--> statement-breakpoint
ALTER TABLE "events" ALTER COLUMN "redacted" SET DEFAULT false;--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "events_tenant_fingerprint_unique" ON "events" USING btree ("tenant_id","fingerprint");