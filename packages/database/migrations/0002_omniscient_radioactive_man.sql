ALTER TABLE "events" ADD COLUMN "http_status_code" integer;--> statement-breakpoint
ALTER TABLE "events" ADD COLUMN "http_method" text;--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "correlation_state_tenant_key_unique" ON "correlation_state" USING btree ("tenant_id","key");