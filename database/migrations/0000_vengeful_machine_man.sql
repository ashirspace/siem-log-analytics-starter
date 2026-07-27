CREATE TABLE `api_keys` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`name` varchar(255) NOT NULL,
	`key_hash` varchar(128) NOT NULL,
	`scopes` json NOT NULL,
	`active` boolean NOT NULL DEFAULT true,
	`last_used_at` datetime(3),
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `api_keys_id` PRIMARY KEY(`id`),
	CONSTRAINT `api_keys_key_hash_unique` UNIQUE(`key_hash`)
);
--> statement-breakpoint
CREATE TABLE `organizations` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`name` varchar(255) NOT NULL,
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `organizations_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `refresh_tokens` (
	`id` varchar(36) NOT NULL,
	`user_id` varchar(36) NOT NULL,
	`token_hash` varchar(128) NOT NULL,
	`rotated_from` varchar(36),
	`revoked_at` datetime(3),
	`expires_at` datetime(3) NOT NULL,
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `refresh_tokens_id` PRIMARY KEY(`id`),
	CONSTRAINT `refresh_tokens_token_hash_unique` UNIQUE(`token_hash`)
);
--> statement-breakpoint
CREATE TABLE `tenants` (
	`id` varchar(36) NOT NULL,
	`name` varchar(255) NOT NULL,
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `tenants_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `users` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`email` varchar(320) NOT NULL,
	`password_hash` text NOT NULL,
	`role` enum('super_admin','security_admin','soc_manager','soc_analyst','read_only','integration_service') NOT NULL DEFAULT 'soc_analyst',
	`display_name` varchar(255),
	`active` boolean NOT NULL DEFAULT true,
	`failed_login_attempts` int NOT NULL DEFAULT 0,
	`locked_until` datetime(3),
	`created_at` datetime(3) NOT NULL,
	`updated_at` datetime(3) NOT NULL,
	CONSTRAINT `users_id` PRIMARY KEY(`id`),
	CONSTRAINT `users_email_unique` UNIQUE(`email`)
);
--> statement-breakpoint
CREATE TABLE `assets` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`hostname` varchar(255),
	`ip` varchar(45),
	`criticality` varchar(32) NOT NULL DEFAULT 'low',
	`environment` varchar(100) NOT NULL DEFAULT 'production',
	`owner` varchar(255),
	`business_service` varchar(255),
	`public_facing` boolean NOT NULL DEFAULT false,
	`labels` json NOT NULL,
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `assets_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `collectors` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`name` varchar(255) NOT NULL,
	`kind` varchar(100) NOT NULL,
	`last_heartbeat_at` datetime(3),
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `collectors_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `identities` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`username` varchar(255) NOT NULL,
	`domain` varchar(255),
	`department` varchar(255),
	`role` varchar(255),
	`privileged` boolean NOT NULL DEFAULT false,
	`account_status` varchar(50) NOT NULL DEFAULT 'active',
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `identities_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `sources` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`name` varchar(255) NOT NULL,
	`source_type` varchar(100) NOT NULL,
	`integration` varchar(255),
	`last_event_at` datetime(3),
	`silence_threshold_minutes` int NOT NULL DEFAULT 60,
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `sources_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `dead_letter_events` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`stage` varchar(100) NOT NULL,
	`reason` text NOT NULL,
	`payload` json NOT NULL,
	`delivery_attempts` int NOT NULL DEFAULT 1,
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `dead_letter_events_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `events` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`fingerprint` varchar(128) NOT NULL,
	`schema_version` varchar(32) NOT NULL DEFAULT '1.0.0',
	`timestamp` datetime(3) NOT NULL,
	`received_at` datetime(3) NOT NULL,
	`processed_at` datetime(3),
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
	CONSTRAINT `events_id` PRIMARY KEY(`id`),
	CONSTRAINT `events_tenant_fingerprint_unique` UNIQUE(`tenant_id`,`fingerprint`)
);
--> statement-breakpoint
CREATE TABLE `allowlists` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`kind` varchar(100) NOT NULL,
	`value` varchar(500) NOT NULL,
	`reason` text,
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `allowlists_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `rule_versions` (
	`id` varchar(36) NOT NULL,
	`rule_id` varchar(36) NOT NULL,
	`version` int NOT NULL,
	`definition` json NOT NULL,
	`approved_by` varchar(36),
	`status` varchar(50) NOT NULL DEFAULT 'pending',
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `rule_versions_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `rules` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`rule_key` varchar(255) NOT NULL,
	`name` varchar(255) NOT NULL,
	`description` text NOT NULL,
	`rule_type` enum('pattern','threshold','correlation','sigma') NOT NULL,
	`severity` enum('informational','low','medium','high','critical') NOT NULL,
	`confidence` int NOT NULL DEFAULT 50,
	`enabled` boolean NOT NULL DEFAULT true,
	`current_version` int NOT NULL DEFAULT 1,
	`mitre_tactics` json NOT NULL,
	`mitre_techniques` json NOT NULL,
	`required_data_sources` json NOT NULL,
	`grouping_fields` json NOT NULL,
	`time_window_seconds` int,
	`suppression_window_seconds` int NOT NULL DEFAULT 120,
	`false_positive_guidance` text,
	`recommended_action` text,
	`created_at` datetime(3) NOT NULL,
	`updated_at` datetime(3) NOT NULL,
	CONSTRAINT `rules_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `suppression_rules` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`rule_id` varchar(36),
	`match_field` varchar(255) NOT NULL,
	`match_value` varchar(500) NOT NULL,
	`reason` text,
	`expires_at` datetime(3),
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `suppression_rules_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `alert_comments` (
	`id` varchar(36) NOT NULL,
	`alert_id` varchar(36) NOT NULL,
	`author_id` varchar(36),
	`body` text NOT NULL,
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `alert_comments_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `alert_events` (
	`id` varchar(36) NOT NULL,
	`alert_id` varchar(36) NOT NULL,
	`event_id` varchar(36) NOT NULL,
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `alert_events_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `alert_status_history` (
	`id` varchar(36) NOT NULL,
	`alert_id` varchar(36) NOT NULL,
	`from_status` enum('open','acknowledged','investigating','contained','resolved','false_positive','closed','reopened'),
	`to_status` enum('open','acknowledged','investigating','contained','resolved','false_positive','closed','reopened') NOT NULL,
	`changed_by` varchar(36),
	`reason` text,
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `alert_status_history_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `alerts` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`rule_id` varchar(36) NOT NULL,
	`rule_version` int NOT NULL DEFAULT 1,
	`title` varchar(500) NOT NULL,
	`explanation` text NOT NULL,
	`severity` enum('informational','low','medium','high','critical') NOT NULL,
	`confidence` int NOT NULL DEFAULT 50,
	`risk_score` int NOT NULL DEFAULT 0,
	`status` enum('open','acknowledged','investigating','contained','resolved','false_positive','closed','reopened') NOT NULL DEFAULT 'open',
	`source_ip` varchar(45),
	`destination_ip` varchar(45),
	`user_name` varchar(255),
	`host_name` varchar(255),
	`first_seen` datetime(3) NOT NULL,
	`last_seen` datetime(3) NOT NULL,
	`event_count` int NOT NULL DEFAULT 1,
	`mitre_tactics` json NOT NULL,
	`mitre_techniques` json NOT NULL,
	`assignee_id` varchar(36),
	`tags` json NOT NULL,
	`recommended_actions` json NOT NULL,
	`dedupe_key` varchar(500) NOT NULL,
	`created_at` datetime(3) NOT NULL,
	`updated_at` datetime(3) NOT NULL,
	CONSTRAINT `alerts_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `feedback` (
	`id` varchar(36) NOT NULL,
	`alert_id` varchar(36) NOT NULL,
	`rule_id` varchar(36) NOT NULL,
	`analyst_id` varchar(36),
	`feedback_type` enum('true_positive','false_positive','expected_activity','duplicate','needs_more_data') NOT NULL,
	`reason` text,
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `feedback_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `tuning_recommendations` (
	`id` varchar(36) NOT NULL,
	`rule_id` varchar(36) NOT NULL,
	`recommendation_type` varchar(100) NOT NULL,
	`rationale` text NOT NULL,
	`status` varchar(50) NOT NULL DEFAULT 'pending',
	`reviewed_by` varchar(36),
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `tuning_recommendations_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `incident_alerts` (
	`id` varchar(36) NOT NULL,
	`incident_id` varchar(36) NOT NULL,
	`alert_id` varchar(36) NOT NULL,
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `incident_alerts_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `incident_comments` (
	`id` varchar(36) NOT NULL,
	`incident_id` varchar(36) NOT NULL,
	`author_id` varchar(36),
	`body` text NOT NULL,
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `incident_comments_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `incident_evidence` (
	`id` varchar(36) NOT NULL,
	`incident_id` varchar(36) NOT NULL,
	`kind` varchar(100) NOT NULL,
	`reference` text NOT NULL,
	`description` text,
	`added_by` varchar(36),
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `incident_evidence_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `incidents` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`title` varchar(500) NOT NULL,
	`priority` enum('informational','low','medium','high','critical') NOT NULL,
	`status` enum('new','triaged','investigating','contained','recovering','resolved','closed') NOT NULL DEFAULT 'new',
	`owner_id` varchar(36),
	`notes` text,
	`sla_due_at` datetime(3),
	`created_at` datetime(3) NOT NULL,
	`updated_at` datetime(3) NOT NULL,
	`closed_at` datetime(3),
	CONSTRAINT `incidents_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `audit_log` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`actor_id` varchar(36),
	`actor_type` varchar(50) NOT NULL DEFAULT 'user',
	`action` varchar(255) NOT NULL,
	`target_type` varchar(100),
	`target_id` varchar(255),
	`metadata` json NOT NULL,
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `audit_log_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `correlation_state` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`key` varchar(500) NOT NULL,
	`window_start` datetime(3) NOT NULL,
	`window_end` datetime(3) NOT NULL,
	`count` int NOT NULL DEFAULT 0,
	`state` json NOT NULL,
	`updated_at` datetime(3) NOT NULL,
	CONSTRAINT `correlation_state_id` PRIMARY KEY(`id`),
	CONSTRAINT `correlation_state_tenant_key_unique` UNIQUE(`tenant_id`,`key`)
);
--> statement-breakpoint
CREATE TABLE `notification_channels` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`kind` varchar(100) NOT NULL,
	`config` json NOT NULL,
	`enabled` varchar(10) NOT NULL DEFAULT 'false',
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `notification_channels_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `report_schedules` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`report_type` varchar(100) NOT NULL,
	`cron_expression` varchar(255) NOT NULL,
	`enabled` varchar(10) NOT NULL DEFAULT 'true',
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `report_schedules_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `reports` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`report_type` varchar(100) NOT NULL,
	`format` varchar(50) NOT NULL,
	`window_hours` int NOT NULL,
	`file_path` text,
	`generated_by` varchar(36),
	`created_at` datetime(3) NOT NULL,
	CONSTRAINT `reports_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
ALTER TABLE `api_keys` ADD CONSTRAINT `api_keys_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `organizations` ADD CONSTRAINT `organizations_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `refresh_tokens` ADD CONSTRAINT `refresh_tokens_user_id_users_id_fk` FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `users` ADD CONSTRAINT `users_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `assets` ADD CONSTRAINT `assets_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `collectors` ADD CONSTRAINT `collectors_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `identities` ADD CONSTRAINT `identities_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `sources` ADD CONSTRAINT `sources_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `dead_letter_events` ADD CONSTRAINT `dead_letter_events_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `events` ADD CONSTRAINT `events_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `allowlists` ADD CONSTRAINT `allowlists_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `rule_versions` ADD CONSTRAINT `rule_versions_rule_id_rules_id_fk` FOREIGN KEY (`rule_id`) REFERENCES `rules`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `rules` ADD CONSTRAINT `rules_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `suppression_rules` ADD CONSTRAINT `suppression_rules_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `suppression_rules` ADD CONSTRAINT `suppression_rules_rule_id_rules_id_fk` FOREIGN KEY (`rule_id`) REFERENCES `rules`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `alert_comments` ADD CONSTRAINT `alert_comments_alert_id_alerts_id_fk` FOREIGN KEY (`alert_id`) REFERENCES `alerts`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `alert_comments` ADD CONSTRAINT `alert_comments_author_id_users_id_fk` FOREIGN KEY (`author_id`) REFERENCES `users`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `alert_events` ADD CONSTRAINT `alert_events_alert_id_alerts_id_fk` FOREIGN KEY (`alert_id`) REFERENCES `alerts`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `alert_status_history` ADD CONSTRAINT `alert_status_history_alert_id_alerts_id_fk` FOREIGN KEY (`alert_id`) REFERENCES `alerts`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `alert_status_history` ADD CONSTRAINT `alert_status_history_changed_by_users_id_fk` FOREIGN KEY (`changed_by`) REFERENCES `users`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `alerts` ADD CONSTRAINT `alerts_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `alerts` ADD CONSTRAINT `alerts_rule_id_rules_id_fk` FOREIGN KEY (`rule_id`) REFERENCES `rules`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `alerts` ADD CONSTRAINT `alerts_assignee_id_users_id_fk` FOREIGN KEY (`assignee_id`) REFERENCES `users`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `feedback` ADD CONSTRAINT `feedback_alert_id_alerts_id_fk` FOREIGN KEY (`alert_id`) REFERENCES `alerts`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `feedback` ADD CONSTRAINT `feedback_rule_id_rules_id_fk` FOREIGN KEY (`rule_id`) REFERENCES `rules`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `feedback` ADD CONSTRAINT `feedback_analyst_id_users_id_fk` FOREIGN KEY (`analyst_id`) REFERENCES `users`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `tuning_recommendations` ADD CONSTRAINT `tuning_recommendations_rule_id_rules_id_fk` FOREIGN KEY (`rule_id`) REFERENCES `rules`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `tuning_recommendations` ADD CONSTRAINT `tuning_recommendations_reviewed_by_users_id_fk` FOREIGN KEY (`reviewed_by`) REFERENCES `users`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `incident_alerts` ADD CONSTRAINT `incident_alerts_incident_id_incidents_id_fk` FOREIGN KEY (`incident_id`) REFERENCES `incidents`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `incident_alerts` ADD CONSTRAINT `incident_alerts_alert_id_alerts_id_fk` FOREIGN KEY (`alert_id`) REFERENCES `alerts`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `incident_comments` ADD CONSTRAINT `incident_comments_incident_id_incidents_id_fk` FOREIGN KEY (`incident_id`) REFERENCES `incidents`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `incident_comments` ADD CONSTRAINT `incident_comments_author_id_users_id_fk` FOREIGN KEY (`author_id`) REFERENCES `users`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `incident_evidence` ADD CONSTRAINT `incident_evidence_incident_id_incidents_id_fk` FOREIGN KEY (`incident_id`) REFERENCES `incidents`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `incident_evidence` ADD CONSTRAINT `incident_evidence_added_by_users_id_fk` FOREIGN KEY (`added_by`) REFERENCES `users`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `incidents` ADD CONSTRAINT `incidents_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `incidents` ADD CONSTRAINT `incidents_owner_id_users_id_fk` FOREIGN KEY (`owner_id`) REFERENCES `users`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `audit_log` ADD CONSTRAINT `audit_log_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `audit_log` ADD CONSTRAINT `audit_log_actor_id_users_id_fk` FOREIGN KEY (`actor_id`) REFERENCES `users`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `correlation_state` ADD CONSTRAINT `correlation_state_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `notification_channels` ADD CONSTRAINT `notification_channels_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `report_schedules` ADD CONSTRAINT `report_schedules_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `reports` ADD CONSTRAINT `reports_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `reports` ADD CONSTRAINT `reports_generated_by_users_id_fk` FOREIGN KEY (`generated_by`) REFERENCES `users`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE INDEX `events_tenant_timestamp_idx` ON `events` (`tenant_id`,`timestamp`);--> statement-breakpoint
CREATE INDEX `events_source_idx` ON `events` (`source`);--> statement-breakpoint
CREATE INDEX `events_severity_idx` ON `events` (`severity`);--> statement-breakpoint
CREATE INDEX `events_host_idx` ON `events` (`host_name`);--> statement-breakpoint
CREATE INDEX `events_user_idx` ON `events` (`user_name`);--> statement-breakpoint
CREATE INDEX `events_source_ip_idx` ON `events` (`source_ip`);--> statement-breakpoint
CREATE INDEX `events_destination_ip_idx` ON `events` (`destination_ip`);--> statement-breakpoint
CREATE INDEX `events_event_code_idx` ON `events` (`event_code`);