<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Journal;

/**
 * Change-journal table definition (M4.4 foundation).
 *
 * Pure value object for naming, versioning and DDL — no
 * database access here. Table/column identifiers are fixed
 * literals; only the WordPress prefix and charset collation
 * (trusted site configuration, never user input) are composed
 * in. The lifecycle owns its schema version separately from
 * the M2 event table so neither lifecycle can break the other.
 *
 * Columns: internal auto-increment id (DB efficiency only,
 * never the journal identity), opaque journal_id (unique),
 * control, lifecycle status, server-side desired-state code,
 * bounded before-state JSON, verification and rollback
 * outcomes, audit flag, UTC start, nullable UTC completion.
 *
 * Indexes (each justified, no more): unique journal_id
 * (identity enforcement + lookup + finalization guard),
 * control_id, status, started_at (bounded listings and
 * retention ordering).
 */
final class HardeningJournalSchema
{
    public const TABLE_SUFFIX = 'kumaro_shield_hardening_journal';

    public const SCHEMA_VERSION = 1;

    public const SCHEMA_OPTION = 'kumaro_shield_journal_schema_version';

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
            throw new \InvalidArgumentException('Hardening journal schema requires a table name and charset collation.');
        }

        return 'CREATE TABLE IF NOT EXISTS `' . $table . '` ('
            . '`id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT, '
            . '`journal_id` VARCHAR(64) NOT NULL, '
            . '`control_id` VARCHAR(64) NOT NULL, '
            . '`status` VARCHAR(16) NOT NULL, '
            . '`desired_state` VARCHAR(120) NOT NULL, '
            . '`before_state_json` TEXT NOT NULL, '
            . '`verification` VARCHAR(16) NOT NULL, '
            . '`rollback_status` VARCHAR(16) NOT NULL, '
            . '`audit_recorded` TINYINT(1) NOT NULL, '
            . '`started_at` DATETIME NOT NULL, '
            . '`completed_at` DATETIME NULL, '
            . 'PRIMARY KEY (`id`), '
            . 'UNIQUE KEY `journal_id` (`journal_id`), '
            . 'KEY `control_id` (`control_id`), '
            . 'KEY `status` (`status`), '
            . 'KEY `started_at` (`started_at`)'
            . ') ' . $charset_collate;
    }
}
