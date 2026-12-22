<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Event\Persistence;

/**
 * Security-event table definition (M2.2 foundation).
 *
 * Pure value object for naming, versioning and DDL — no database
 * access here. Table/column identifiers are fixed literals; only the
 * WordPress prefix and charset collation (both trusted site
 * configuration, never user input) are composed in.
 *
 * Columns: internal auto-increment id (DB efficiency only, never the
 * event identity), opaque event_id (unique), type, severity, source,
 * UTC occurred_at, JSON context payload, UTC created_at.
 *
 * Indexes (each justified, no more): unique event_id (identity
 * enforcement + lookup), occurred_at (pruning + ordering),
 * (event_type, occurred_at) and (severity, occurred_at) (bounded
 * filtered listings expected from M3 reporting).
 */
final class SecurityEventSchema
{
    public const TABLE_SUFFIX = 'kumaro_shield_events';

    public const SCHEMA_VERSION = 1;

    public const SCHEMA_OPTION = 'kumaro_shield_schema_version';

    public static function table_name(string $prefix): string
    {
        return $prefix . self::TABLE_SUFFIX;
    }

    /**
     * Idempotent DDL: CREATE TABLE IF NOT EXISTS is safe on repeated
     * activation and concurrent activation, and never drops data.
     * Future schema versions add explicit forward-only ALTER branches
     * in the installer — never destructive recreation.
     *
     * Identifiers are concatenated, not sprintf-formatted, so a
     * pathological prefix cannot break format-string parsing.
     *
     * @throws \InvalidArgumentException On empty table or collation.
     */
    public static function create_table_sql(string $table, string $charset_collate): string
    {
        if ($table === '' || $charset_collate === '') {
            throw new \InvalidArgumentException('Security event schema requires a table name and charset collation.');
        }

        return 'CREATE TABLE IF NOT EXISTS `' . $table . '` ('
            . '`id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT, '
            . '`event_id` VARCHAR(32) NOT NULL, '
            . '`event_type` VARCHAR(128) NOT NULL, '
            . '`severity` VARCHAR(16) NOT NULL, '
            . '`source` VARCHAR(64) NOT NULL, '
            . '`occurred_at` DATETIME NOT NULL, '
            . '`context_json` LONGTEXT NOT NULL, '
            . '`created_at` DATETIME NOT NULL, '
            . 'PRIMARY KEY (`id`), '
            . 'UNIQUE KEY `event_id` (`event_id`), '
            . 'KEY `occurred_at` (`occurred_at`), '
            . 'KEY `type_occurred` (`event_type`, `occurred_at`), '
            . 'KEY `severity_occurred` (`severity`, `occurred_at`)'
            . ') ' . $charset_collate;
    }
}
