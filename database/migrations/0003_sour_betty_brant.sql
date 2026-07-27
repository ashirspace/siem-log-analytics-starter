CREATE TEMPORARY TABLE `sources_dedup` AS
SELECT `tenant_id`, `name`, MIN(`id`) AS `keep_id`, MAX(`last_event_at`) AS `last_event_at`
FROM `sources`
GROUP BY `tenant_id`, `name`;--> statement-breakpoint
UPDATE `sources` s
INNER JOIN `sources_dedup` d ON d.`keep_id` = s.`id`
SET s.`last_event_at` = d.`last_event_at`;--> statement-breakpoint
DELETE s FROM `sources` s
INNER JOIN `sources_dedup` d ON d.`tenant_id` = s.`tenant_id` AND d.`name` = s.`name`
WHERE s.`id` <> d.`keep_id`;--> statement-breakpoint
DROP TEMPORARY TABLE `sources_dedup`;--> statement-breakpoint
ALTER TABLE `sources` ADD CONSTRAINT `sources_tenant_name_unique` UNIQUE(`tenant_id`,`name`);--> statement-breakpoint
CREATE INDEX `sources_tenant_last_event_idx` ON `sources` (`tenant_id`,`last_event_at`);
