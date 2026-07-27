CREATE TABLE `connectors` (
  `id` varchar(36) NOT NULL,
  `tenant_id` varchar(36) NOT NULL,
  `name` varchar(255) NOT NULL,
  `description` text,
  `connector_type` varchar(32) NOT NULL,
  `source` varchar(255) NOT NULL,
  `source_type` varchar(100) NOT NULL,
  `enabled` boolean NOT NULL DEFAULT false,
  `status` varchar(32) NOT NULL DEFAULT 'never_run',
  `base_url` varchar(2048),
  `http_method` varchar(12) NOT NULL DEFAULT 'GET',
  `authentication_type` varchar(32) NOT NULL DEFAULT 'none',
  `credential_reference` varchar(255),
  `authentication_config` json NOT NULL,
  `headers` json NOT NULL,
  `query_parameters` json NOT NULL,
  `request_body` json,
  `polling_interval_seconds` int NOT NULL DEFAULT 300,
  `timeout_ms` int NOT NULL DEFAULT 10000,
  `events_path` varchar(500),
  `pagination_type` varchar(32) NOT NULL DEFAULT 'none',
  `pagination_parameter` varchar(255),
  `next_cursor_path` varchar(500),
  `next_url_path` varchar(500),
  `timestamp_parameter` varchar(255),
  `parser_override` varchar(100),
  `last_cursor` text,
  `last_run_at` datetime(3),
  `last_success_at` datetime(3),
  `last_failure_at` datetime(3),
  `last_event_at` datetime(3),
  `consecutive_failures` int NOT NULL DEFAULT 0,
  `events_received` bigint unsigned NOT NULL DEFAULT 0,
  `max_events_per_run` int NOT NULL DEFAULT 1000,
  `max_pages_per_run` int NOT NULL DEFAULT 20,
  `allow_private_networks` boolean NOT NULL DEFAULT false,
  `webhook_signature_header` varchar(255),
  `ip_allowlist` json NOT NULL,
  `run_lock_token` varchar(64),
  `run_lock_until` datetime(3),
  `created_by` varchar(36),
  `created_at` datetime(3) NOT NULL,
  `updated_at` datetime(3) NOT NULL,
  CONSTRAINT `connectors_id` PRIMARY KEY (`id`),
  CONSTRAINT `connectors_tenant_name_unique` UNIQUE (`tenant_id`, `name`),
  CONSTRAINT `connectors_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`),
  CONSTRAINT `connectors_created_by_users_id_fk` FOREIGN KEY (`created_by`) REFERENCES `users` (`id`)
);
--> statement-breakpoint
CREATE INDEX `connectors_tenant_status_idx` ON `connectors` (`tenant_id`, `status`);
--> statement-breakpoint
CREATE INDEX `connectors_scheduler_idx` ON `connectors` (`enabled`, `connector_type`, `last_run_at`);
--> statement-breakpoint
CREATE INDEX `connectors_lock_idx` ON `connectors` (`run_lock_until`);
--> statement-breakpoint
CREATE TABLE `connector_runs` (
  `id` varchar(36) NOT NULL,
  `tenant_id` varchar(36) NOT NULL,
  `connector_id` varchar(36) NOT NULL,
  `trigger_type` varchar(32) NOT NULL,
  `status` varchar(32) NOT NULL DEFAULT 'running',
  `started_at` datetime(3) NOT NULL,
  `completed_at` datetime(3),
  `events_fetched` int NOT NULL DEFAULT 0,
  `events_published` int NOT NULL DEFAULT 0,
  `events_skipped` int NOT NULL DEFAULT 0,
  `request_count` int NOT NULL DEFAULT 0,
  `response_status` int,
  `next_cursor` text,
  `error_code` varchar(64),
  `error_message` text,
  `duration_ms` int,
  `created_at` datetime(3) NOT NULL,
  CONSTRAINT `connector_runs_id` PRIMARY KEY (`id`),
  CONSTRAINT `connector_runs_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`),
  CONSTRAINT `connector_runs_connector_id_connectors_id_fk` FOREIGN KEY (`connector_id`) REFERENCES `connectors` (`id`) ON DELETE CASCADE
);
--> statement-breakpoint
CREATE INDEX `connector_runs_connector_started_idx` ON `connector_runs` (`connector_id`, `started_at`);
--> statement-breakpoint
CREATE INDEX `connector_runs_tenant_started_idx` ON `connector_runs` (`tenant_id`, `started_at`);
--> statement-breakpoint
CREATE INDEX `connector_runs_status_idx` ON `connector_runs` (`status`);
--> statement-breakpoint
CREATE TABLE `connector_webhook_keys` (
  `id` varchar(36) NOT NULL,
  `connector_id` varchar(36) NOT NULL,
  `key_hash` varchar(64) NOT NULL,
  `key_prefix` varchar(24) NOT NULL,
  `rate_limit_per_minute` int NOT NULL DEFAULT 600,
  `created_at` datetime(3) NOT NULL,
  `expires_at` datetime(3),
  `last_used_at` datetime(3),
  `revoked_at` datetime(3),
  CONSTRAINT `connector_webhook_keys_id` PRIMARY KEY (`id`),
  CONSTRAINT `connector_webhook_keys_hash_unique` UNIQUE (`key_hash`),
  CONSTRAINT `connector_webhook_keys_connector_id_connectors_id_fk` FOREIGN KEY (`connector_id`) REFERENCES `connectors` (`id`) ON DELETE CASCADE
);
--> statement-breakpoint
CREATE INDEX `connector_webhook_keys_prefix_idx` ON `connector_webhook_keys` (`key_prefix`);
--> statement-breakpoint
CREATE INDEX `connector_webhook_keys_connector_idx` ON `connector_webhook_keys` (`connector_id`);
