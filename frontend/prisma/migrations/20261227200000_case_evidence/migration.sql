CREATE UNIQUE INDEX `ManualCase_id_projectId_key` ON `ManualCase`(`id`, `projectId`);
CREATE TABLE `CaseEvidence` (
 `id` VARCHAR(191) NOT NULL, `projectId` VARCHAR(191) NOT NULL,
 `caseId` VARCHAR(191) NOT NULL, `sourceType` VARCHAR(32) NOT NULL,
 `archiveId` VARCHAR(64) NOT NULL, `observationId` VARCHAR(64) NOT NULL,
 `offset` INTEGER NOT NULL, `snapshot` JSON NOT NULL,
 `snapshotSha256` VARCHAR(64) NOT NULL, `createdById` VARCHAR(191) NOT NULL,
 `createdAt` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
 UNIQUE INDEX `CaseEvidence_case_source_key` (`caseId`,`projectId`,`sourceType`,`archiveId`,`observationId`),
 PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
ALTER TABLE `CaseEvidence` ADD CONSTRAINT `CaseEvidence_caseId_projectId_fkey` FOREIGN KEY (`caseId`,`projectId`) REFERENCES `ManualCase`(`id`,`projectId`) ON DELETE CASCADE ON UPDATE CASCADE;
