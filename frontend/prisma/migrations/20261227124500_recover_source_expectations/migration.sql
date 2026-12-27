CREATE TABLE `SocExpectedSource` (
 `id` VARCHAR(191) NOT NULL, `projectId` VARCHAR(191) NOT NULL,
 `siteId` VARCHAR(64) COLLATE utf8mb4_bin NOT NULL, `sensorId` VARCHAR(64) COLLATE utf8mb4_bin NOT NULL,
 `source` VARCHAR(32) COLLATE utf8mb4_bin NOT NULL, `cadenceMinutes` INTEGER NOT NULL, `enabled` BOOLEAN NOT NULL DEFAULT true,
 `revision` INTEGER NOT NULL DEFAULT 1, `createdAt` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3), `updatedAt` DATETIME(3) NOT NULL,
 PRIMARY KEY (`id`), UNIQUE INDEX `SocExpectedSource_projectId_siteId_sensorId_source_key` (`projectId`,`siteId`,`sensorId`,`source`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
ALTER TABLE `SocExpectedSource` ADD CONSTRAINT `SocExpectedSource_projectId_fkey` FOREIGN KEY (`projectId`) REFERENCES `Project`(`id`) ON DELETE CASCADE ON UPDATE CASCADE;
