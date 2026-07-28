UPDATE `sources` AS `source_row`
JOIN (
  SELECT
    `id`,
    ROW_NUMBER() OVER (
      PARTITION BY `tenant_id`
      ORDER BY
        CASE WHEN `enabled` = true THEN 0 ELSE 1 END,
        CASE WHEN `last_seen_at` IS NULL THEN 1 ELSE 0 END,
        `last_seen_at` DESC,
        `created_at` DESC
    ) AS `source_rank`
  FROM `sources`
) AS `ranked_sources` ON `ranked_sources`.`id` = `source_row`.`id`
SET
  `source_row`.`enabled` = false,
  `source_row`.`status` = 'disabled',
  `source_row`.`updated_at` = CURRENT_TIMESTAMP(3)
WHERE `ranked_sources`.`source_rank` > 1;
--> statement-breakpoint
ALTER TABLE `source_api_keys`
  DROP FOREIGN KEY `source_api_keys_source_id_sources_id_fk`;
--> statement-breakpoint
ALTER TABLE `source_api_keys`
  ADD CONSTRAINT `source_api_keys_source_id_sources_id_fk`
  FOREIGN KEY (`source_id`) REFERENCES `sources` (`id`) ON DELETE CASCADE;
