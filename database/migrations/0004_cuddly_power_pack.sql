ALTER TABLE `events` ADD `detection_completed_at` datetime(3);--> statement-breakpoint
CREATE INDEX `events_tenant_detection_pending_idx` ON `events` (`tenant_id`,`detection_completed_at`);