-- Add fields and table missing from the historical migration chain.
ALTER TABLE `CaptureSession`
  ADD COLUMN `trafficIntelligence` JSON NULL,
  ADD COLUMN `findings` JSON NULL,
  ADD COLUMN `captureStatus` VARCHAR(191) NOT NULL DEFAULT 'idle',
  ADD COLUMN `captureComplete` BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN `captureStartedAt` DATETIME(3) NULL,
  ADD COLUMN `captureStoppedAt` DATETIME(3) NULL;
CREATE TABLE `Playbook` (
    `id` VARCHAR(191) NOT NULL,
    `name` VARCHAR(191) NOT NULL,
    `description` VARCHAR(191) NULL,
    `category` VARCHAR(191) NOT NULL,
    `priority` VARCHAR(191) NOT NULL,
    `status` VARCHAR(191) NOT NULL DEFAULT 'active',
    `steps` JSON NOT NULL,
    `stepCount` INTEGER NOT NULL DEFAULT 0,
    `author` VARCHAR(191) NULL,
    `authorId` VARCHAR(191) NOT NULL,
    `tags` JSON NOT NULL,
    `triggerCount` INTEGER NOT NULL DEFAULT 0,
    `lastExecuted` DATETIME(3) NULL,
    `version` VARCHAR(191) NOT NULL DEFAULT '1.0.0',
    `createdAt` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    `updatedAt` DATETIME(3) NOT NULL,
    `projectId` VARCHAR(191) NOT NULL,

    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
ALTER TABLE `Playbook` ADD CONSTRAINT `Playbook_projectId_fkey` FOREIGN KEY (`projectId`) REFERENCES `Project`(`id`) ON DELETE CASCADE ON UPDATE CASCADE;
