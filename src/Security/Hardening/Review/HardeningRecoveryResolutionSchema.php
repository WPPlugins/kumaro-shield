<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Review;

/**
 * Resolution table definition (M4.6 governance).
 *
 * Pure value object for naming, versioning and DDL — no
 * database access here. Identifiers are fixed literals;
 * only the WordPress prefix and charset collation (trusted
 * site configuration, never user input) are composed in.
 * The resolution lifecycle owns its schema version
 * separately from the M2 event and M4.4 journal tables so
 * no lifecycle can break another.
 *
 * Columns: internal auto-increment id (DB efficiency only),
 * opaque resolution_id (unique), opaque journal_id (unique —
 * one final resolution per journal entry), control,
 * disposition, reviewed-analysis snapshot (classification,
 * eligibility, explanation, fingerprint), UTC reviewed and
 * creation instants.
 *
 * Indexes (each justified, no more): unique resolution_id
 * (identity + lookup), unique journal_id (one-resolution
 * rule + lookup + race guard), reviewed_at (bounded
 * newest-first listings).
 */
final class HardeningRecoveryResolutionSchema
{
    public const TABLE_SUFFIX = 'kumaro_shield_hardening_resolutions';

    public const SCHEMA_VERSION = 1;

    public const SCHEMA_OPTION = 'kumaro_shield_resolution_schema_version';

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
            throw new \InvalidArgumentException('Recovery resolution schema requires a table name and charset collation.');
        }

        return 'CREATE TABLE IF NOT EXISTS `' . $table . '` ('
            . '`id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT, '
            . '`resolution_id` VARCHAR(64) NOT NULL, '
            . '`journal_id` VARCHAR(64) NOT NULL, '
            . '`control_id` VARCHAR(64) NOT NULL, '
            . '`disposition` VARCHAR(32) NOT NULL, '
            . '`analysis_classification` VARCHAR(32) NOT NULL, '
            . '`analysis_eligibility` VARCHAR(32) NOT NULL, '
            . '`analysis_explanation` VARCHAR(64) NOT NULL, '
            . '`analysis_fingerprint` CHAR(64) NOT NULL, '
            . '`reviewed_at` DATETIME NOT NULL, '
            . '`created_at` DATETIME NOT NULL, '
            . 'PRIMARY KEY (`id`), '
            . 'UNIQUE KEY `resolution_id` (`resolution_id`), '
            . 'UNIQUE KEY `journal_id` (`journal_id`), '
            . 'KEY `reviewed_at` (`reviewed_at`)'
            . ') ' . $charset_collate;
    }
}
