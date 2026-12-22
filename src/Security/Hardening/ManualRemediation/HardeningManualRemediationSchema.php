<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\ManualRemediation;

/**
 * Manual-remediation case table definition (M4.7 tracking).
 *
 * Pure value object for naming, versioning and DDL — no
 * database access here. Identifiers are fixed literals;
 * only the WordPress prefix and charset collation (trusted
 * site configuration, never user input) are composed in.
 * The tracking lifecycle owns its schema version
 * separately from the M2 event, M4.4 journal, and M4.6
 * resolution tables so no lifecycle can break another.
 *
 * Columns: internal auto-increment id (DB efficiency only),
 * opaque case_id (unique), opaque resolution_id (unique —
 * one tracking case per governance decision), journal and
 * control identities, bounded status, desired-state
 * provenance, verification result, UTC opened/updated
 * instants, nullable UTC verification instant, and the
 * optimistic-concurrency version.
 *
 * Indexes (each justified, no more): unique case_id
 * (identity + lookup + race guard), unique resolution_id
 * (one-case rule + lookup + race guard), status (bounded
 * active listings), updated_at (bounded newest-first
 * listings).
 */
final class HardeningManualRemediationSchema
{
    public const TABLE_SUFFIX = 'kumaro_shield_hardening_manual_cases';

    public const SCHEMA_VERSION = 1;

    public const SCHEMA_OPTION = 'kumaro_shield_manual_remediation_schema_version';

    public static function table_name(string $prefix): string
    {
        return $prefix . self::TABLE_SUFFIX;
    }

    /**
     * Idempotent DDL: CREATE TABLE IF NOT EXISTS is safe on
     * repeated activation and concurrent activation, and never
     * drops data. Future versions add explicit forward-only
     * ALTER branches in the installer — never destructive
     * recreation.
     *
     * @throws \InvalidArgumentException On empty table or collation.
     */
    public static function create_table_sql(string $table, string $charset_collate): string
    {
        if ($table === '' || $charset_collate === '') {
            throw new \InvalidArgumentException('Manual remediation schema requires a table name and charset collation.');
        }

        return 'CREATE TABLE IF NOT EXISTS `' . $table . '` ('
            . '`id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT, '
            . '`case_id` VARCHAR(64) NOT NULL, '
            . '`resolution_id` VARCHAR(64) NOT NULL, '
            . '`journal_id` VARCHAR(64) NOT NULL, '
            . '`control_id` VARCHAR(64) NOT NULL, '
            . '`status` VARCHAR(32) NOT NULL, '
            . '`desired_state_code` VARCHAR(120) NOT NULL, '
            . '`verification_result` VARCHAR(32) NOT NULL, '
            . '`opened_at` DATETIME NOT NULL, '
            . '`updated_at` DATETIME NOT NULL, '
            . '`verified_at` DATETIME NULL DEFAULT NULL, '
            . '`version` BIGINT(20) UNSIGNED NOT NULL, '
            . 'PRIMARY KEY (`id`), '
            . 'UNIQUE KEY `case_id` (`case_id`), '
            . 'UNIQUE KEY `resolution_id` (`resolution_id`), '
            . 'KEY `status` (`status`), '
            . 'KEY `updated_at` (`updated_at`)'
            . ') ' . $charset_collate;
    }
}
