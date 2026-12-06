CREATE TABLE `app_facilities` (
	`id` varchar(80) NOT NULL,
	`name` varchar(255) NOT NULL,
	`city` varchar(255),
	`sector` varchar(255),
	`priority` varchar(20),
	`status` varchar(40),
	`contactName` varchar(255),
	`contactRole` varchar(255),
	`mobile` varchar(80),
	`phone` varchar(80),
	`email` varchar(320),
	`website` varchar(500),
	`notes` text,
	`updatedBy` varchar(255),
	`updatedAt` bigint NOT NULL,
	CONSTRAINT `app_facilities_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `app_logs` (
	`id` varchar(80) NOT NULL,
	`type` varchar(50),
	`title` varchar(500),
	`detail` text,
	`actor` varchar(255),
	`timestamp` bigint NOT NULL,
	CONSTRAINT `app_logs_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `app_sessions` (
	`jti` varchar(80) NOT NULL,
	`userId` varchar(80) NOT NULL,
	`createdAt` bigint NOT NULL,
	`expiresAt` bigint NOT NULL,
	`revokedAt` bigint,
	CONSTRAINT `app_sessions_jti` PRIMARY KEY(`jti`)
);
--> statement-breakpoint
CREATE TABLE `app_tasks` (
	`id` varchar(80) NOT NULL,
	`title` varchar(500) NOT NULL,
	`facilityId` varchar(80),
	`facilityName` varchar(255),
	`due` varchar(100),
	`priority` varchar(30),
	`completed` tinyint NOT NULL DEFAULT 0,
	`createdBy` varchar(255),
	`createdAt` bigint NOT NULL,
	CONSTRAINT `app_tasks_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `app_users` (
	`id` varchar(80) NOT NULL,
	`email` varchar(320) NOT NULL,
	`name` varchar(255) NOT NULL,
	`password_hash` varchar(255) NOT NULL,
	`role` varchar(20) NOT NULL DEFAULT 'employee',
	`active` tinyint NOT NULL DEFAULT 1,
	`created_at` bigint NOT NULL,
	CONSTRAINT `app_users_id` PRIMARY KEY(`id`),
	CONSTRAINT `app_users_email_unique` UNIQUE(`email`)
);
--> statement-breakpoint
CREATE INDEX `idx_facility_name` ON `app_facilities` (`name`);--> statement-breakpoint
CREATE INDEX `idx_logs_timestamp` ON `app_logs` (`timestamp`);--> statement-breakpoint
CREATE INDEX `idx_sessions_user` ON `app_sessions` (`userId`);