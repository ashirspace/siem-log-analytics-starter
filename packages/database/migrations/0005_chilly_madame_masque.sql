ALTER TABLE `alerts` ADD `detection_identity` varchar(64);--> statement-breakpoint
CREATE TEMPORARY TABLE `_alert_event_keepers` AS
SELECT MIN(`id`) AS `id`
FROM `alert_events`
GROUP BY `alert_id`, `event_id`;--> statement-breakpoint
DELETE FROM `alert_events`
WHERE `id` NOT IN (SELECT `id` FROM `_alert_event_keepers`);--> statement-breakpoint
DROP TEMPORARY TABLE `_alert_event_keepers`;--> statement-breakpoint
ALTER TABLE `alert_events` ADD CONSTRAINT `alert_events_alert_event_unique` UNIQUE(`alert_id`,`event_id`);--> statement-breakpoint
ALTER TABLE `alerts` ADD CONSTRAINT `alerts_tenant_detection_identity_unique` UNIQUE(`tenant_id`,`detection_identity`);--> statement-breakpoint
CREATE INDEX `alerts_tenant_created_idx` ON `alerts` (`tenant_id`,`created_at`);
