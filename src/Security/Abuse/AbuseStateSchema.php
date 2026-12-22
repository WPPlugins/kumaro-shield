<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Behavioral-state table definition (M7.3 foundation).
 *
 * Pure value object for naming, versioning and DDL — no
 * database access here. Table/column identifiers are fixed
 * literals; only the WordPress prefix and charset collation
 * (both trusted site configuration, never user input) are
 * composed in.
 *
 * One row is the bounded aggregate for (site scope, actor
 * key, window, epoch bucket, state version): eleven closed
 * saturating counters plus absolute first/last/expiry times
 * and a store-managed revision. No raw request history, no
 * IP column, no identity material beyond the pseudonymous
 * actor key, no payload of any kind.
 *
 * Counters use explicit columns (not JSON): every increment
 * stays a single-statement atomic UPSERT with per-column
 * LEAST() saturation, portable across MySQL 5.7+/8.x and
 * MariaDB without version-specific JSON functions.
 *
 * Indexes (each justified, no more): the primary key is the
 * logical identity (concurrency-safe UPSERT target + point
 * lookup); (site_scope, expiry) serves bounded earliest-first
 * pruning and site-scoped live counts.
 */
final class AbuseStateSchema
{
    public const TABLE_SUFFIX = 'kumaro_shield_abuse_state';

    public const SCHEMA_VERSION = 1;

    public const SCHEMA_OPTION = 'kumaro_shield_abuse_state_schema_version';

    public static function table_name(string $prefix): string
    {
        return $prefix . self::TABLE_SUFFIX;
    }

    /**
     * Idempotent DDL: CREATE TABLE IF NOT EXISTS is safe on
     * repeated activation and concurrent activation, and never
     * drops data. Future schema versions add explicit
     * forward-only ALTER branches in the installer — never
     * destructive recreation.
     *
     * Identifiers are concatenated, not sprintf-formatted, so a
     * pathological prefix cannot break format-string parsing.
     *
     * @throws \InvalidArgumentException On empty table or collation.
     */
    public static function create_table_sql(string $table, string $charset_collate): string
    {
        if ($table === '' || $charset_collate === '') {
            throw new \InvalidArgumentException('Abuse state schema requires a table name and charset collation.');
        }

        return 'CREATE TABLE IF NOT EXISTS `' . $table . '` ('
            . '`site_scope` VARCHAR(64) NOT NULL, '
            . '`actor_key` CHAR(32) NOT NULL, '
            . '`window_code` VARCHAR(16) NOT NULL, '
            . '`bucket_id` BIGINT(20) UNSIGNED NOT NULL, '
            . '`state_version` SMALLINT UNSIGNED NOT NULL, '
            . '`classifier_version` SMALLINT UNSIGNED NOT NULL DEFAULT 1, '
            . '`c_requests` INT UNSIGNED NOT NULL DEFAULT 0, '
            . '`c_burst` INT UNSIGNED NOT NULL DEFAULT 0, '
            . '`c_routes` INT UNSIGNED NOT NULL DEFAULT 0, '
            . '`c_errors` INT UNSIGNED NOT NULL DEFAULT 0, '
            . '`c_auth_failures` INT UNSIGNED NOT NULL DEFAULT 0, '
            . '`c_waf_signals` INT UNSIGNED NOT NULL DEFAULT 0, '
            . '`c_enumeration` INT UNSIGNED NOT NULL DEFAULT 0, '
            . '`c_probing` INT UNSIGNED NOT NULL DEFAULT 0, '
            . '`c_automation` INT UNSIGNED NOT NULL DEFAULT 0, '
            . '`c_repetition` INT UNSIGNED NOT NULL DEFAULT 0, '
            . '`c_method_anomaly` INT UNSIGNED NOT NULL DEFAULT 0, '
            . '`first_seen` BIGINT(20) UNSIGNED NOT NULL, '
            . '`last_seen` BIGINT(20) UNSIGNED NOT NULL, '
            . '`expiry` BIGINT(20) UNSIGNED NOT NULL, '
            . '`revision` BIGINT(20) UNSIGNED NOT NULL DEFAULT 0, '
            . 'PRIMARY KEY (`site_scope`, `actor_key`, `window_code`, `bucket_id`, `state_version`), '
            . 'KEY `site_expiry` (`site_scope`, `expiry`)'
            . ') ' . $charset_collate;
    }
}
