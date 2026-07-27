ALTER TABLE `sources`
  ADD COLUMN `parser_name` varchar(100) NOT NULL DEFAULT 'auto',
  ADD COLUMN `enabled` boolean NOT NULL DEFAULT true,
  ADD COLUMN `status` varchar(32) NOT NULL DEFAULT 'disconnected',
  ADD COLUMN `last_seen_at` datetime(3),
  ADD COLUMN `last_error` text,
  ADD COLUMN `events_received` bigint unsigned NOT NULL DEFAULT 0,
  ADD COLUMN `events_rejected` bigint unsigned NOT NULL DEFAULT 0,
  ADD COLUMN `updated_at` datetime(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3);
--> statement-breakpoint
CREATE TABLE `source_api_keys` (
  `id` varchar(36) NOT NULL,
  `source_id` varchar(36) NOT NULL,
  `key_prefix` varchar(24) NOT NULL,
  `key_hash` varchar(64) NOT NULL,
  `enabled` boolean NOT NULL DEFAULT true,
  `created_at` datetime(3) NOT NULL,
  `expires_at` datetime(3),
  `last_used_at` datetime(3),
  `revoked_at` datetime(3),
  `rate_limit_per_minute` int NOT NULL DEFAULT 6000,
  CONSTRAINT `source_api_keys_id` PRIMARY KEY (`id`),
  CONSTRAINT `source_api_keys_key_hash_unique` UNIQUE (`key_hash`),
  CONSTRAINT `source_api_keys_source_id_sources_id_fk`
    FOREIGN KEY (`source_id`) REFERENCES `sources` (`id`)
);
--> statement-breakpoint
CREATE INDEX `source_api_keys_prefix_idx` ON `source_api_keys` (`key_prefix`);
--> statement-breakpoint
CREATE INDEX `source_api_keys_source_idx` ON `source_api_keys` (`source_id`);
--> statement-breakpoint
CREATE TABLE `event_dedup` (
  `fingerprint` varchar(128) NOT NULL,
  `source_id` varchar(36) NOT NULL,
  `created_at` datetime(3) NOT NULL,
  `expires_at` datetime(3) NOT NULL,
  CONSTRAINT `event_dedup_fingerprint_unique` UNIQUE (`fingerprint`)
);
--> statement-breakpoint
CREATE INDEX `event_dedup_expires_idx` ON `event_dedup` (`expires_at`);
--> statement-breakpoint
RENAME TABLE `events` TO `events_legacy`;
--> statement-breakpoint
CREATE TABLE `events_hot` (
  `id` varchar(36) NOT NULL,
  `tenant_id` varchar(36) NOT NULL,
  `source_id` varchar(36),
  `fingerprint` varchar(128) NOT NULL,
  `schema_version` varchar(32) NOT NULL DEFAULT '1.0.0',
  `timestamp` datetime(3) NOT NULL,
  `received_at` datetime(3) NOT NULL,
  `processed_at` datetime(3),
  `detection_completed_at` datetime(3),
  `source` varchar(255) NOT NULL,
  `source_type` varchar(100) NOT NULL,
  `collector` varchar(255),
  `integration` varchar(255),
  `parser_name` varchar(255),
  `parser_version` varchar(64),
  `host_name` varchar(255),
  `host_ip` varchar(45),
  `user_name` varchar(255),
  `user_domain` varchar(255),
  `source_ip` varchar(45),
  `destination_ip` varchar(45),
  `event_category` varchar(100),
  `event_type` varchar(100),
  `event_action` varchar(255),
  `event_outcome` varchar(50),
  `event_code` varchar(100),
  `severity` enum('informational','low','medium','high','critical') NOT NULL DEFAULT 'informational',
  `risk_score` int NOT NULL DEFAULT 0,
  `http_status_code` int,
  `http_method` varchar(16),
  `message` text,
  `raw_message` text,
  `redacted` boolean NOT NULL DEFAULT false,
  `redacted_fields` json NOT NULL,
  `archive_path` text,
  `document` json NOT NULL,
  `tags` json NOT NULL,
  `created_at` datetime(3) NOT NULL,
  CONSTRAINT `events_hot_pk` PRIMARY KEY (`id`, `received_at`),
  INDEX `events_tenant_timestamp_idx` (`tenant_id`, `timestamp`),
  INDEX `events_tenant_detection_pending_idx` (`tenant_id`, `detection_completed_at`),
  INDEX `events_tenant_fingerprint_idx` (`tenant_id`, `fingerprint`),
  INDEX `events_source_idx` (`source`),
  INDEX `events_severity_idx` (`severity`),
  INDEX `events_host_idx` (`host_name`),
  INDEX `events_user_idx` (`user_name`),
  INDEX `events_source_ip_idx` (`source_ip`),
  INDEX `events_destination_ip_idx` (`destination_ip`),
  INDEX `events_event_code_idx` (`event_code`)
)
PARTITION BY RANGE COLUMNS (`received_at`) (
  PARTITION `p_future` VALUES LESS THAN (MAXVALUE)
);
--> statement-breakpoint
INSERT INTO `events_hot` (
  `id`, `tenant_id`, `fingerprint`, `schema_version`, `timestamp`, `received_at`,
  `processed_at`, `detection_completed_at`, `source`, `source_type`, `collector`,
  `integration`, `parser_name`, `parser_version`, `host_name`, `host_ip`, `user_name`,
  `user_domain`, `source_ip`, `destination_ip`, `event_category`, `event_type`,
  `event_action`, `event_outcome`, `event_code`, `severity`, `risk_score`,
  `http_status_code`, `http_method`, `message`, `raw_message`, `redacted`,
  `redacted_fields`, `archive_path`, `document`, `tags`, `created_at`
)
SELECT
  `id`, `tenant_id`, `fingerprint`, `schema_version`, `timestamp`, `received_at`,
  `processed_at`, `detection_completed_at`, `source`, `source_type`, `collector`,
  `integration`, `parser_name`, `parser_version`, `host_name`, `host_ip`, `user_name`,
  `user_domain`, `source_ip`, `destination_ip`, `event_category`, `event_type`,
  `event_action`, `event_outcome`, `event_code`, `severity`, `risk_score`,
  `http_status_code`, `http_method`, `message`, `raw_message`, `redacted`,
  `redacted_fields`, `archive_path`, `document`, `tags`, `received_at`
FROM `events_legacy`;
--> statement-breakpoint
INSERT IGNORE INTO `event_dedup` (`fingerprint`, `source_id`, `created_at`, `expires_at`)
SELECT `fingerprint`, COALESCE(`source_id`, 'legacy'), `received_at`,
       DATE_ADD(`received_at`, INTERVAL 78 HOUR)
FROM `events_hot`;
--> statement-breakpoint
DROP TABLE `events_legacy`;
--> statement-breakpoint
ALTER TABLE `dead_letter_events`
  ADD COLUMN `source_id` varchar(36),
  ADD COLUMN `source_name` varchar(255),
  ADD COLUMN `expires_at` datetime(3);
--> statement-breakpoint
ALTER TABLE `rules`
  ADD COLUMN `base_risk_score` int NOT NULL DEFAULT 50,
  ADD COLUMN `platforms` json,
  ADD COLUMN `event_categories` json,
  ADD COLUMN `event_types` json,
  ADD COLUMN `required_fields` json,
  ADD COLUMN `recommended_actions` json;
--> statement-breakpoint
UPDATE `rules`
SET `platforms` = JSON_ARRAY(),
    `event_categories` = JSON_ARRAY(),
    `event_types` = JSON_ARRAY(),
    `required_fields` = JSON_ARRAY(),
    `recommended_actions` = CASE
      WHEN `recommended_action` IS NULL THEN JSON_ARRAY()
      ELSE JSON_ARRAY(`recommended_action`)
    END;
--> statement-breakpoint
ALTER TABLE `rules`
  MODIFY `platforms` json NOT NULL,
  MODIFY `event_categories` json NOT NULL,
  MODIFY `event_types` json NOT NULL,
  MODIFY `required_fields` json NOT NULL,
  MODIFY `recommended_actions` json NOT NULL;
--> statement-breakpoint
CREATE TABLE `alert_evidence` (
  `id` varchar(36) NOT NULL,
  `alert_id` varchar(36) NOT NULL,
  `original_event_id` varchar(36),
  `event_timestamp` datetime(3) NOT NULL,
  `event_snapshot` json NOT NULL,
  `created_at` datetime(3) NOT NULL,
  CONSTRAINT `alert_evidence_id` PRIMARY KEY (`id`),
  CONSTRAINT `alert_evidence_alert_event_unique` UNIQUE (`alert_id`, `original_event_id`),
  CONSTRAINT `alert_evidence_alert_id_alerts_id_fk`
    FOREIGN KEY (`alert_id`) REFERENCES `alerts` (`id`)
);
--> statement-breakpoint
CREATE INDEX `alert_evidence_alert_idx` ON `alert_evidence` (`alert_id`);
--> statement-breakpoint
CREATE TABLE `automation_outbox` (
  `id` varchar(36) NOT NULL,
  `alert_id` varchar(36),
  `event_type` varchar(100) NOT NULL,
  `payload` json NOT NULL,
  `status` varchar(32) NOT NULL DEFAULT 'pending',
  `attempt_count` int NOT NULL DEFAULT 0,
  `next_attempt_at` datetime(3) NOT NULL,
  `last_attempt_at` datetime(3),
  `last_error` text,
  `delivered_at` datetime(3),
  `created_at` datetime(3) NOT NULL,
  `updated_at` datetime(3) NOT NULL,
  CONSTRAINT `automation_outbox_id` PRIMARY KEY (`id`),
  CONSTRAINT `automation_outbox_alert_id_alerts_id_fk`
    FOREIGN KEY (`alert_id`) REFERENCES `alerts` (`id`)
);
--> statement-breakpoint
CREATE INDEX `automation_outbox_dispatch_idx`
  ON `automation_outbox` (`status`, `next_attempt_at`);
--> statement-breakpoint
CREATE TABLE `retention_history` (
  `id` varchar(36) NOT NULL,
  `status` varchar(32) NOT NULL,
  `dry_run` varchar(5) NOT NULL DEFAULT 'false',
  `cutoff_at` datetime(3) NOT NULL,
  `partitions_dropped` json NOT NULL,
  `estimated_rows_removed` bigint unsigned NOT NULL DEFAULT 0,
  `error` text,
  `started_at` datetime(3) NOT NULL,
  `completed_at` datetime(3) NOT NULL,
  CONSTRAINT `retention_history_id` PRIMARY KEY (`id`)
);
--> statement-breakpoint
CREATE TABLE `system_health_history` (
  `id` varchar(36) NOT NULL,
  `service` varchar(100) NOT NULL,
  `status` varchar(32) NOT NULL,
  `latency_ms` int,
  `message` text,
  `checked_at` datetime(3) NOT NULL,
  CONSTRAINT `system_health_history_id` PRIMARY KEY (`id`)
);
--> statement-breakpoint
CREATE INDEX `system_health_service_checked_idx`
  ON `system_health_history` (`service`, `checked_at`);
