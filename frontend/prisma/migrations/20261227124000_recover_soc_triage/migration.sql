CREATE TABLE `SocAlertTriage` (
  `id` VARCHAR(191) NOT NULL, `projectId` VARCHAR(191) NOT NULL,
  `archiveId` VARCHAR(64) NOT NULL, `alertId` VARCHAR(64) NOT NULL,
  `sourceType` VARCHAR(32) NOT NULL, `status` VARCHAR(191) NOT NULL DEFAULT 'acknowledged',
  `note` TEXT NOT NULL, `linkedCaseId` VARCHAR(191) NULL, `updatedById` VARCHAR(191) NOT NULL,
  `revision` INTEGER NOT NULL DEFAULT 1, `createdAt` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3), `updatedAt` DATETIME(3) NOT NULL,
  PRIMARY KEY (`id`), UNIQUE INDEX `SocAlertTriage_projectId_archiveId_alertId_key`(`projectId`,`archiveId`,`alertId`),
  INDEX `SocAlertTriage_projectId_status_updatedAt_idx`(`projectId`,`status`,`updatedAt`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
ALTER TABLE `SocAlertTriage` ADD CONSTRAINT `SocAlertTriage_projectId_fkey` FOREIGN KEY (`projectId`) REFERENCES `Project` (`id`) ON DELETE CASCADE ON UPDATE CASCADE;
