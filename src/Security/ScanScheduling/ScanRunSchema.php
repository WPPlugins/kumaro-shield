<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\ScanScheduling;

/**
 * Scan-run table definition (M5.10 durable scheduling).
 *
 * Pure value object for naming, versioning and DDL — no database
 * access here. Table/column identifiers are fixed literals; only
 * the WordPress site prefix and charset collation (both trusted
 * site configuration, never user input) are composed in.
 *
 * Site-scoped table (site prefix, never base/network prefix),
 * consistent with every existing Kumaro Shield table: a paused
 * scan belongs to the site that started it, and site A can never
 * progress site B's run. No source content lives here — cursor
 * JSON carries root-relative positions only, zone counts carry
 * tallies only, and every other column is a bounded scalar.
 *
 * Concurrency design: `active_scope` holds the scope key
 * ('full' or 'zone:<NAME>') while a run is QUEUED/RUNNING/PAUSED
 * and NULL once terminal. The UNIQUE key on it is the atomic
 * single-active-full-scan gate — concurrent starters race on
 * the INSERT, exactly one wins, the loser converges on the
 * winner via SCOPE_BUSY. Version CAS (`state_version`) plus
 * lease token/generation guards ride in the UPDATE WHERE
 * clauses, so no SELECT-then-UPDATE hope anywhere.
 *
 * Columns: opaque run id, scope coordinates, single-active key,
 * lifecycle status, bounded cursor JSON, root identity
 * (flavor + canonical, for ROOT_CHANGED detection), version,
 * lease terms, batch/counter accounting, latching coverage
 * flags, bounded zone-count JSON, failure/limit cause, domain
 * timestamps (Unix ints, nullable), row stamps (UTC DATETIME).
 *
 * Indexes (each justified, no more): primary id (point lookup),
 * unique active_scope (single-active gate), status (bounded
 * resumable listing for manual/server-cron recovery).
 */
final class ScanRunSchema
{
    public const TABLE_SUFFIX = 'kumaro_shield_scan_runs';

    public const SCHEMA_VERSION = 1;

    public const SCHEMA_OPTION = 'kumaro_shield_scan_runs_schema_version';

    public static function table_name(string $prefix): string
    {
        return $prefix . self::TABLE_SUFFIX;
    }

    /**
     * Scope key for the single-active gate: 'full', or
     * 'zone:<NAME>' for zone scopes.
     */
    public static function active_scope_key(string $scope_type, ?string $scope_zone): string
    {
        if ($scope_type === 'zone' && is_string($scope_zone) && $scope_zone !== '') {
            return 'zone:' . $scope_zone;
        }

        return 'full';
    }

    /**
     * Idempotent DDL: CREATE TABLE IF NOT EXISTS is safe on
     * repeated activation and concurrent activation, and never
     * drops data. Future schema versions add explicit
     * forward-only ALTER branches in the installer — never
     * destructive recreation, never automatic row deletion
     * (scan-run history retention is DEFERRED; active/failed
     * diagnostic state is never removed automatically).
     *
     * @throws \InvalidArgumentException On empty table or collation.
     */
    public static function create_table_sql(string $table, string $charset_collate): string
    {
        if ($table === '' || $charset_collate === '') {
            throw new \InvalidArgumentException('Scan-run schema requires a table name and charset collation.');
        }

        return 'CREATE TABLE IF NOT EXISTS `' . $table . '` ('
            . '`id` CHAR(32) NOT NULL, '
            . '`scope_type` VARCHAR(16) NOT NULL, '
            . '`scope_zone` VARCHAR(32) NULL DEFAULT NULL, '
            . '`active_scope` VARCHAR(32) NULL DEFAULT NULL, '
            . '`status` VARCHAR(16) NOT NULL, '
            . '`cursor_json` TEXT NULL DEFAULT NULL, '
            . '`root_flavor` VARCHAR(16) NOT NULL, '
            . '`root_canonical` VARCHAR(1024) NOT NULL, '
            . '`state_version` BIGINT(20) UNSIGNED NOT NULL, '
            . '`lease_token` CHAR(32) NULL DEFAULT NULL, '
            . '`lease_generation` BIGINT(20) UNSIGNED NULL DEFAULT NULL, '
            . '`lease_acquired_at` BIGINT(20) UNSIGNED NULL DEFAULT NULL, '
            . '`lease_expires_at` BIGINT(20) UNSIGNED NULL DEFAULT NULL, '
            . '`batch_count` BIGINT(20) UNSIGNED NOT NULL, '
            . '`entries_processed` BIGINT(20) UNSIGNED NOT NULL, '
            . '`directories_processed` BIGINT(20) UNSIGNED NOT NULL, '
            . '`symlinks_skipped` BIGINT(20) UNSIGNED NOT NULL, '
            . '`unsafe_targets` BIGINT(20) UNSIGNED NOT NULL, '
            . '`unreadable_entries` BIGINT(20) UNSIGNED NOT NULL, '
            . '`unreadable_subtrees` BIGINT(20) UNSIGNED NOT NULL, '
            . '`disappeared_entries` BIGINT(20) UNSIGNED NOT NULL, '
            . '`depth_cut` BIGINT(20) UNSIGNED NOT NULL, '
            . '`had_symlink` TINYINT(1) NOT NULL DEFAULT 0, '
            . '`had_unsafe` TINYINT(1) NOT NULL DEFAULT 0, '
            . '`had_unreadable_subtree` TINYINT(1) NOT NULL DEFAULT 0, '
            . '`had_hard_limit` TINYINT(1) NOT NULL DEFAULT 0, '
            . '`had_depth_cut` TINYINT(1) NOT NULL DEFAULT 0, '
            . '`zone_counts_json` TEXT NOT NULL, '
            . '`failure_code` VARCHAR(64) NULL DEFAULT NULL, '
            . '`limit_reason` VARCHAR(64) NULL DEFAULT NULL, '
            . '`started_at` BIGINT(20) NULL DEFAULT NULL, '
            . '`run_updated_at` BIGINT(20) NULL DEFAULT NULL, '
            . '`completed_at` BIGINT(20) NULL DEFAULT NULL, '
            . '`created_at` DATETIME NOT NULL, '
            . '`updated_at` DATETIME NOT NULL, '
            . 'PRIMARY KEY (`id`), '
            . 'UNIQUE KEY `active_scope` (`active_scope`), '
            . 'KEY `status` (`status`)'
            . ') ' . $charset_collate;
    }
}
