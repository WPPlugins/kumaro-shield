<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

/**
 * Findings table definition (M5.9 foundation).
 *
 * Pure value object for naming, versioning and DDL — no database
 * access here. Table/column identifiers are fixed literals; only
 * the WordPress site prefix and charset collation (both trusted
 * site configuration, never user input) are composed in.
 *
 * Site-scoped table (site prefix, never base/network
 * prefix), consistent with every existing Kumaro Shield table:
 * scanner evidence is collected per site and review state
 * belongs to the site that observed it. There is no
 * network-admin findings surface in M5.9 (FULL_FINDINGS_UI =
 * DEFERRED).
 *
 * Columns: internal auto-increment id (record identity only,
 * never evidence identity), opaque fingerprint (unique evidence
 * identity), source coordinates (type, rule/detector ID,
 * site-relative path, zone), detector severity/confidence
 * (persisted as observed — never boosted across signals),
 * bounded review wording (title/summary), lifecycle status plus
 * review and resolution metadata, occurrence accounting
 * (first/last seen, distinct-run count), bounded JSON metadata
 * (detail, never identity), evidence version, first/last scan
 * run linkage, row timestamps.
 *
 * Indexes (each justified, no more): unique fingerprint
 * (race-safe dedup + lookup), status / source_type / severity /
 * last_seen_at (bounded filtered listings), relative_path
 * prefix (per-file evidence lookup).
 */
final class FindingSchema
{
    public const TABLE_SUFFIX = 'kumaro_shield_findings';

    public const SCHEMA_VERSION = 1;

    public const SCHEMA_OPTION = 'kumaro_shield_findings_schema_version';

    public static function table_name(string $prefix): string
    {
        return $prefix . self::TABLE_SUFFIX;
    }

    /**
     * Idempotent DDL: CREATE TABLE IF NOT EXISTS is safe on
     * repeated activation and concurrent activation, and never
     * drops data. Future schema versions add explicit
     * forward-only ALTER branches in the installer — never
     * destructive recreation, never automatic row deletion.
     *
     * @throws \InvalidArgumentException On empty table or collation.
     */
    public static function create_table_sql(string $table, string $charset_collate): string
    {
        if ($table === '' || $charset_collate === '') {
            throw new \InvalidArgumentException('Findings schema requires a table name and charset collation.');
        }

        return 'CREATE TABLE IF NOT EXISTS `' . $table . '` ('
            . '`id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT, '
            . '`fingerprint` CHAR(64) NOT NULL, '
            . '`source_type` VARCHAR(32) NOT NULL, '
            . '`source_id` VARCHAR(128) NOT NULL, '
            . '`relative_path` VARCHAR(1024) NOT NULL, '
            . '`zone` VARCHAR(32) NULL DEFAULT NULL, '
            . '`severity` VARCHAR(16) NOT NULL, '
            . '`confidence` VARCHAR(16) NOT NULL, '
            . '`title` VARCHAR(512) NOT NULL, '
            . '`summary` VARCHAR(1024) NOT NULL, '
            . '`status` VARCHAR(16) NOT NULL, '
            . '`first_seen_at` DATETIME NOT NULL, '
            . '`last_seen_at` DATETIME NOT NULL, '
            . '`occurrence_count` BIGINT(20) UNSIGNED NOT NULL, '
            . '`reviewed_at` DATETIME NULL DEFAULT NULL, '
            . '`reviewed_by` BIGINT(20) UNSIGNED NULL DEFAULT NULL, '
            . '`review_reason` VARCHAR(500) NULL DEFAULT NULL, '
            . '`resolution` VARCHAR(32) NULL DEFAULT NULL, '
            . '`metadata_json` TEXT NOT NULL, '
            . '`evidence_version` VARCHAR(128) NOT NULL, '
            . '`first_seen_run_id` CHAR(32) NULL DEFAULT NULL, '
            . '`last_seen_run_id` CHAR(32) NULL DEFAULT NULL, '
            . '`created_at` DATETIME NOT NULL, '
            . '`updated_at` DATETIME NOT NULL, '
            . 'PRIMARY KEY (`id`), '
            . 'UNIQUE KEY `fingerprint` (`fingerprint`), '
            . 'KEY `status` (`status`), '
            . 'KEY `source_type` (`source_type`), '
            . 'KEY `severity` (`severity`), '
            . 'KEY `last_seen_at` (`last_seen_at`), '
            . 'KEY `relative_path` (`relative_path`(191))'
            . ') ' . $charset_collate;
    }
}
