CREATE TABLE `website_connections` (
	`id` varchar(36) NOT NULL,
	`tenant_id` varchar(36) NOT NULL,
	`created_by` varchar(36),
	`website_url` varchar(512) NOT NULL,
	`source_name` varchar(255) NOT NULL,
	`api_key_hash` varchar(128) NOT NULL,
	`api_key_prefix` varchar(24) NOT NULL,
	`active` boolean NOT NULL DEFAULT true,
	`verification_started_at` datetime(3) NOT NULL,
	`last_received_at` datetime(3),
	`last_tested_at` datetime(3),
	`disconnected_at` datetime(3),
	`created_at` datetime(3) NOT NULL,
	`updated_at` datetime(3) NOT NULL,
	CONSTRAINT `website_connections_id` PRIMARY KEY(`id`),
	CONSTRAINT `website_connections_tenant_website_unique` UNIQUE(`tenant_id`,`website_url`),
	CONSTRAINT `website_connections_api_key_hash_unique` UNIQUE(`api_key_hash`)
);
--> statement-breakpoint
ALTER TABLE `website_connections` ADD CONSTRAINT `website_connections_tenant_id_tenants_id_fk` FOREIGN KEY (`tenant_id`) REFERENCES `tenants`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE `website_connections` ADD CONSTRAINT `website_connections_created_by_users_id_fk` FOREIGN KEY (`created_by`) REFERENCES `users`(`id`) ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE INDEX `website_connections_tenant_idx` ON `website_connections` (`tenant_id`);--> statement-breakpoint
CREATE INDEX `website_connections_source_idx` ON `website_connections` (`source_name`);
