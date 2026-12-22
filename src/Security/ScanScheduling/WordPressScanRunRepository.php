<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\ScanScheduling;

use Kumaro\Shield\Security\Event\Persistence\DatabaseConnection;
use Kumaro\Shield\Security\Event\Persistence\PersistenceException;
use Kumaro\Shield\Security\Scanner\Inventory\ScanBudget;
use Kumaro\Shield\Security\Scanner\Run\Clock;
use Kumaro\Shield\Security\Scanner\Run\ScanErrorCode;
use Kumaro\Shield\Security\Scanner\Run\ScanId;
use Kumaro\Shield\Security\Scanner\Run\ScanLease;
use Kumaro\Shield\Security\Scanner\Run\ScanRun;
use Kumaro\Shield\Security\Scanner\Run\ScanRunException;
use Kumaro\Shield\Security\Scanner\Run\ScanRunRepository;
use Kumaro\Shield\Security\Scanner\Run\ScanRunStatus;
use Kumaro\Shield\Security\Scanner\Run\ScanScope;

/**
 * WordPress scan-run repository (M5.10 durable scheduling).
 *
 * SQL port implementation behind ScanRunRepository: fixed
 * statement shapes with separately bound values (table name is
 * trusted fixed composition — prefix plus constant — values
 * only via placeholders; NULLs are literal SQL for absent
 * values, never bound parameters), no direct driver use (the
 * shared DatabaseConnection seam owns the driver).
 *
 * Race safety without SELECT-then-UPDATE hope: every mutation
 * is a single conditional UPDATE carrying the version CAS and
 * the lease guard in its WHERE clause, so concurrent workers
 * serialize on the row — exactly one wins, losers classify via
 * a post-write read (missing → RUN_NOT_FOUND, version drift →
 * STATE_CONFLICT, guard mismatch → LEASE_BUSY/LEASE_STALE).
 * The single-active gate rides the `active_scope` UNIQUE key:
 * concurrent creates race on the INSERT and exactly one wins.
 */
final class WordPressScanRunRepository implements ScanRunRepository
{
    private const COLUMNS = '`id`, `scope_type`, `scope_zone`, `active_scope`, `status`, '
        . '`cursor_json`, `root_flavor`, `root_canonical`, `state_version`, '
        . '`lease_token`, `lease_generation`, `lease_acquired_at`, `lease_expires_at`, '
        . '`batch_count`, `entries_processed`, `directories_processed`, `symlinks_skipped`, '
        . '`unsafe_targets`, `unreadable_entries`, `unreadable_subtrees`, `disappeared_entries`, '
        . '`depth_cut`, `had_symlink`, `had_unsafe`, `had_unreadable_subtree`, `had_hard_limit`, '
        . '`had_depth_cut`, `zone_counts_json`, `failure_code`, `limit_reason`, `started_at`, '
        . '`run_updated_at`, `completed_at`, `created_at`, `updated_at`';

    /**
     * @var DatabaseConnection
     */
    private $connection;

    /**
     * @var string
     */
    private $table;

    /**
     * @var ScanBudget
     */
    private $budget;

    /**
     * @var Clock
     */
    private $clock;

    /**
     * @throws \InvalidArgumentException On empty table names.
     */
    public function __construct(DatabaseConnection $connection, string $table, ScanBudget $budget, Clock $clock)
    {
        if ($table === '' || strpos($table, "\0") !== false) {
            throw new \InvalidArgumentException('Scan-run repository requires a table name.');
        }

        $this->connection = $connection;
        $this->table      = $table;
        $this->budget     = $budget;
        $this->clock      = $clock;
    }

    public function create(ScanRun $run): void
    {
        // Fast-path gate with a bounded error before touching the
        // write path; the UNIQUE key below stays the atomic arbiter.
        if ($this->find_active_for_scope($run->scope()) !== null) {
            throw new ScanRunException('A scan is already active for this scope.', ScanErrorCode::SCOPE_BUSY); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }

        try {
            $this->connection->insert($this->table, ScanRunRowCodec::to_insert_row($run, $this->clock->now()));
        } catch (PersistenceException $e) {
            // A concurrent starter won the race: classify the
            // winner instead of surfacing a duplicate-key error.
            $this->throw_classified_create_failure($run, $e);
        }
    }

    /**
     * @throws ScanRunException Duplicate id or busy scope.
     * @throws PersistenceException The original failure when no winner exists.
     */
    private function throw_classified_create_failure(ScanRun $run, PersistenceException $failure): void
    {
        if ($this->fetch_raw($run->id()) !== null) {
            throw new ScanRunException('Duplicate scan identifier.');
        }

        if ($this->find_active_for_scope($run->scope()) !== null) {
            throw new ScanRunException('A scan is already active for this scope.', ScanErrorCode::SCOPE_BUSY); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }

        throw $failure;
    }

    public function get(string $id): ?ScanRun
    {
        try {
            ScanId::assert_valid($id);
        } catch (ScanRunException $exception) {
            return null;
        }

        $row = $this->fetch_raw($id);

        if ($row === null) {
            return null;
        }

        return ScanRunRowCodec::hydrate($row, $this->budget);
    }

    public function save(ScanRun $run, int $expected_version): void
    {
        $stored = $this->fetch_raw($run->id());

        if ($stored === null) {
            throw new ScanRunException('Scan run not found.', ScanErrorCode::RUN_NOT_FOUND); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }

        $this->assert_version($stored, $expected_version);

        if ($run->state_version() === $expected_version) {
            // No-op save (nothing bumped): version already proven,
            // only the lease guard still binds.
            $this->assert_save_lease_match($stored, $run);

            return;
        }

        $now = $this->clock->now();
        $set = self::update_set(ScanRunRowCodec::to_update_row($run, $now), ['created_at']);
        $set['sql'][] = '`state_version` = %d';
        $set['params'][] = $run->state_version();

        $guard = $this->save_lease_guard($run->lease(), $now);
        $sql = 'UPDATE `' . $this->table . '` SET ' . implode(', ', $set['sql'])
            . ' WHERE `id` = %s AND `state_version` = %d AND (' . $guard['sql'] . ')';
        $params = array_merge($set['params'], [$run->id(), $expected_version], $guard['params']);

        $affected = $this->connection->execute($sql, $params);

        if ($affected > 0) {
            return;
        }

        $this->classify_stale_save($run->id(), $expected_version, $run->lease(), $now);
    }

    public function acquire_lease(string $id, ScanLease $lease, int $expected_version): void
    {
        $now = $this->clock->now();

        $affected = $this->connection->execute(
            'UPDATE `' . $this->table . '` SET `lease_token` = %s, `lease_generation` = %d, '
            . '`lease_acquired_at` = %d, `lease_expires_at` = %d, `state_version` = %d, `updated_at` = %s '
            . 'WHERE `id` = %s AND `state_version` = %d AND (`lease_expires_at` IS NULL OR `lease_expires_at` <= %d '
            . 'OR (`lease_token` = %s AND `lease_generation` = %d))',
            [
                $lease->token(),
                $lease->generation(),
                $lease->acquired_at(),
                $lease->expires_at(),
                $expected_version + 1,
                ScanRunRowCodec::format_time($now),
                $id,
                $expected_version,
                $now,
                $lease->token(),
                $lease->generation(),
            ]
        );

        if ($affected > 0) {
            return;
        }

        $stored = $this->fetch_raw($id);

        if ($stored === null) {
            throw new ScanRunException('Scan run not found.', ScanErrorCode::RUN_NOT_FOUND); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }

        $this->assert_version($stored, $expected_version);

        throw new ScanRunException('Scan lease busy: another worker holds it.', ScanErrorCode::LEASE_BUSY); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
    }

    public function release_lease(string $id, string $token, int $generation, int $expected_version): void
    {
        $affected = $this->connection->execute(
            'UPDATE `' . $this->table . '` SET `lease_token` = NULL, `lease_generation` = NULL, '
            . '`lease_acquired_at` = NULL, `lease_expires_at` = NULL, `state_version` = %d, `updated_at` = %s '
            . 'WHERE `id` = %s AND `state_version` = %d AND `lease_token` IS NOT NULL '
            . 'AND `lease_token` = %s AND `lease_generation` = %d',
            [
                $expected_version + 1,
                ScanRunRowCodec::format_time($this->clock->now()),
                $id,
                $expected_version,
                $token,
                $generation,
            ]
        );

        if ($affected > 0) {
            return;
        }

        $stored = $this->fetch_raw($id);

        if ($stored === null) {
            throw new ScanRunException('Scan run not found.', ScanErrorCode::RUN_NOT_FOUND); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }

        $this->assert_version($stored, $expected_version);

        if (!array_key_exists('lease_token', $stored) || $stored['lease_token'] === null) {
            // Idempotent: nothing held, nothing to release.
            return;
        }

        if (is_string($stored['lease_token'])
            && $stored['lease_token'] === $token
            && self::raw_int($stored, 'lease_generation') === $generation) {
            // Defensive: guard matched but the write changed
            // nothing observable — converge to success.
            return;
        }

        throw new ScanRunException('Stale scan lease token.', ScanErrorCode::LEASE_STALE); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
    }

    public function renew_lease(string $id, ScanLease $lease, int $expected_version): void
    {
        $affected = $this->connection->execute(
            'UPDATE `' . $this->table . '` SET `lease_token` = %s, `lease_generation` = %d, '
            . '`lease_acquired_at` = %d, `lease_expires_at` = %d, `state_version` = %d, `updated_at` = %s '
            . 'WHERE `id` = %s AND `state_version` = %d AND `lease_token` = %s AND `lease_generation` = %d',
            [
                $lease->token(),
                $lease->generation(),
                $lease->acquired_at(),
                $lease->expires_at(),
                $expected_version + 1,
                ScanRunRowCodec::format_time($this->clock->now()),
                $id,
                $expected_version,
                $lease->token(),
                $lease->generation(),
            ]
        );

        if ($affected > 0) {
            return;
        }

        $stored = $this->fetch_raw($id);

        if ($stored === null) {
            throw new ScanRunException('Scan run not found.', ScanErrorCode::RUN_NOT_FOUND); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }

        $this->assert_version($stored, $expected_version);

        throw new ScanRunException('Stale scan lease token.', ScanErrorCode::LEASE_STALE); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
    }

    public function cancel(string $id, int $expected_version): ScanRun
    {
        $now = $this->clock->now();

        // Advisory pre-read (the UPDATE below stays the atomic
        // arbiter): cancellation mirrors transition() by stamping
        // started_at when the run never started, and already
        // CANCELLED returns as-is without a version bump.
        $stored = $this->fetch_raw($id);

        if ($stored === null) {
            throw new ScanRunException('Scan run not found.', ScanErrorCode::RUN_NOT_FOUND); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }

        if (array_key_exists('status', $stored) && $stored['status'] === ScanRunStatus::CANCELLED) {
            $cancelled = $this->get($id);

            if ($cancelled === null) {
                throw new PersistenceException('Scan record disappeared during cancellation.');
            }

            return $cancelled;
        }

        $this->assert_version($stored, $expected_version);

        if (!array_key_exists('status', $stored)
            || ($stored['status'] !== ScanRunStatus::QUEUED
                && $stored['status'] !== ScanRunStatus::RUNNING
                && $stored['status'] !== ScanRunStatus::PAUSED)) {
            throw new ScanRunException('Only active scans may be cancelled.', ScanErrorCode::STATE_CONFLICT); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }

        $started = self::raw_int($stored, 'started_at');

        if ($started === null) {
            $started = $now;
        }

        $affected = $this->connection->execute(
            'UPDATE `' . $this->table . '` SET `status` = %s, `active_scope` = NULL, `state_version` = %d, '
            . '`started_at` = %d, `run_updated_at` = %d, `completed_at` = %d, '
            . '`lease_token` = NULL, `lease_generation` = NULL, `lease_acquired_at` = NULL, `lease_expires_at` = NULL, '
            . '`updated_at` = %s '
            . 'WHERE `id` = %s AND `state_version` = %d AND `status` IN (%s, %s, %s)',
            [
                ScanRunStatus::CANCELLED,
                $expected_version + 1,
                $started,
                $now,
                $now,
                ScanRunRowCodec::format_time($now),
                $id,
                $expected_version,
                ScanRunStatus::QUEUED,
                ScanRunStatus::RUNNING,
                ScanRunStatus::PAUSED,
            ]
        );

        if ($affected > 0) {
            try {
                $cancelled = $this->get($id);
            } catch (ScanRunException $exception) {
                // Cancellation committed; only the return-value
                // hydration met a corrupt cursor. Fail closed with
                // the commit stated, never a silent success.
                throw new ScanRunException(
                    'Scan cancelled; stored cursor failed validation.',
                    $exception->error_code() // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }

            if ($cancelled === null) {
                throw new PersistenceException('Scan record disappeared during cancellation.');
            }

            return $cancelled;
        }

        // Lost the race after the pre-read: classify the winner.
        $fresh = $this->fetch_raw($id);

        if ($fresh === null) {
            throw new ScanRunException('Scan run not found.', ScanErrorCode::RUN_NOT_FOUND); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }

        if (array_key_exists('status', $fresh) && $fresh['status'] === ScanRunStatus::CANCELLED) {
            $cancelled = $this->get($id);

            if ($cancelled === null) {
                throw new PersistenceException('Scan record disappeared during cancellation.');
            }

            return $cancelled;
        }

        $this->assert_version($fresh, $expected_version);

        throw new ScanRunException('Only active scans may be cancelled.', ScanErrorCode::STATE_CONFLICT); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
    }

    public function find_active_for_scope(ScanScope $scope): ?ScanRun
    {
        $zone = $scope->zone_name();

        $row = $this->connection->fetch_one(
            'SELECT ' . self::COLUMNS . ' FROM `' . $this->table . '` WHERE `active_scope` = %s LIMIT %d',
            [ScanRunSchema::active_scope_key($scope->type(), $zone), 1]
        );

        if ($row === null) {
            return null;
        }

        return ScanRunRowCodec::hydrate($row, $this->budget);
    }

    /**
     * @return ScanRun[]
     *
     * @throws ScanRunException On out-of-bound limits.
     */
    public function find_resumable(int $limit): array
    {
        if ($limit < 1 || $limit > 100) {
            throw new ScanRunException('Resumable listing limit is outside the bound.');
        }

        $rows = $this->connection->fetch_all(
            'SELECT ' . self::COLUMNS . ' FROM `' . $this->table . '` WHERE `status` = %s '
            . 'ORDER BY `run_updated_at` ASC LIMIT %d',
            [ScanRunStatus::PAUSED, $limit]
        );

        $out = [];

        foreach ($rows as $row) {
            // One corrupt row must never block recovery of the
            // others: skip it here (direct handle() on its id
            // still fails closed loudly).
            try {
                $out[] = ScanRunRowCodec::hydrate($row, $this->budget);
            } catch (ScanRunException $ignored) {
                continue;
            } catch (PersistenceException $ignored) {
                continue;
            }
        }

        return $out;
    }

    /**
     * @return array<string,mixed>|null
     */
    private function fetch_raw(string $id): ?array
    {
        return $this->connection->fetch_one(
            'SELECT ' . self::COLUMNS . ' FROM `' . $this->table . '` WHERE `id` = %s',
            [$id]
        );
    }

    /**
     * @param array<string,mixed> $stored
     *
     * @throws ScanRunException STATE_CONFLICT on version drift.
     * @throws PersistenceException On unreadable version storage.
     */
    private function assert_version(array $stored, int $expected_version): void
    {
        $version = self::raw_int($stored, 'state_version');

        if ($version === null) {
            throw new PersistenceException('Stored scan-run version failed validation.');
        }

        if ($version !== $expected_version) {
            throw new ScanRunException('Scan state conflict: stale version.', ScanErrorCode::STATE_CONFLICT); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }
    }

    /**
     * PHP mirror of the save() lease guard: a stored live lease
     * binds publishes to its holder.
     *
     * @param array<string,mixed> $stored
     *
     * @throws ScanRunException LEASE_STALE on holder mismatch.
     */
    private function assert_save_lease_match(array $stored, ScanRun $incoming): void
    {
        $expires = self::raw_int($stored, 'lease_expires_at');

        if (!array_key_exists('lease_token', $stored) || $stored['lease_token'] === null || $expires === null) {
            return;
        }

        if ($expires <= $this->clock->now()) {
            return;
        }

        $carried = $incoming->lease();

        if ($carried === null
            || !is_string($stored['lease_token'])
            || !$carried->matches($stored['lease_token'], (int) self::raw_int($stored, 'lease_generation'))) {
            throw new ScanRunException('Stale scan lease token.', ScanErrorCode::LEASE_STALE); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }
    }

    /**
     * @return array{sql:string,params:array<int,string|int|float|bool|null>}
     */
    private function save_lease_guard(?ScanLease $carried, int $now): array
    {
        if ($carried === null) {
            return [
                'sql'    => '`lease_expires_at` IS NULL OR `lease_expires_at` <= %d',
                'params' => [$now],
            ];
        }

        return [
            'sql'    => '`lease_expires_at` IS NULL OR `lease_expires_at` <= %d OR (`lease_token` = %s AND `lease_generation` = %d)',
            'params' => [$now, $carried->token(), $carried->generation()],
        ];
    }

    /**
     * Classify a zero-row save: the UPDATE is the arbiter, this
     * read only names the loser.
     *
     * @throws ScanRunException RUN_NOT_FOUND / STATE_CONFLICT / LEASE_STALE.
     */
    private function classify_stale_save(string $id, int $expected_version, ?ScanLease $carried, int $now): void
    {
        $stored = $this->fetch_raw($id);

        if ($stored === null) {
            throw new ScanRunException('Scan run not found.', ScanErrorCode::RUN_NOT_FOUND); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }

        $this->assert_version($stored, $expected_version);

        $expires = self::raw_int($stored, 'lease_expires_at');

        if (array_key_exists('lease_token', $stored)
            && is_string($stored['lease_token'])
            && $expires !== null
            && $expires > $now
            && ($carried === null || !$carried->matches($stored['lease_token'], (int) self::raw_int($stored, 'lease_generation')))) {
            throw new ScanRunException('Stale scan lease token.', ScanErrorCode::LEASE_STALE); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }

        throw new ScanRunException('Scan state conflict: stale version.', ScanErrorCode::STATE_CONFLICT); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
    }

    /**
     * Build the SET list from an update row: NULL values become
     * literal NULL (never bound — wpdb prepare cannot carry
     * NULLs), real values ride placeholders. Column names are
     * fixed literals from our own codec keys.
     *
     * @param array<string,string|int|float|bool|null> $row
     * @param string[] $skip
     *
     * @return array{sql:string[],params:array<int,string|int|float|bool|null>}
     */
    private static function update_set(array $row, array $skip): array
    {
        $sql    = [];
        $params = [];

        foreach ($row as $column => $value) {
            if ($column === 'id' || in_array($column, $skip, true)) {
                continue;
            }

            if ($value === null) {
                $sql[] = '`' . $column . '` = NULL';
                continue;
            }

            if (is_int($value)) {
                $sql[]    = '`' . $column . '` = %d';
                $params[] = $value;
                continue;
            }

            $sql[]    = '`' . $column . '` = %s';
            $params[] = (string) $value;
        }

        return ['sql' => $sql, 'params' => $params];
    }

    /**
     * @param array<string,mixed> $row
     */
    private static function raw_int(array $row, string $field): ?int
    {
        if (!array_key_exists($field, $row) || $row[$field] === null) {
            return null;
        }

        $value = $row[$field];

        if (is_int($value)) {
            return $value;
        }

        if (is_string($value) && ctype_digit($value)) {
            return (int) $value;
        }

        return null;
    }
}
