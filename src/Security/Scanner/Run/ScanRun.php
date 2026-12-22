<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

use Kumaro\Shield\Security\Scanner\Filesystem\ScanRoot;
use Kumaro\Shield\Security\Scanner\Filesystem\ScanZone;
use Kumaro\Shield\Security\Scanner\Inventory\ScanBudget;

/**
 * Durable scan-run state (M5.3 foundation).
 *
 * Mutation-controlled (never open setters): every change returns a
 * new instance with a bumped `state_version`, so the repository can
 * compare-and-swap and stale workers fail instead of overwriting.
 * Holds the authorized ScanRoot object in memory (never serialized
 * in M5.3 — future DB persistence will need a fingerprint, see the
 * architecture record) and accumulates coverage flags no later
 * clean batch may erase.
 *
 * No file contents, no secrets, no absolute outside paths: the only
 * path-shaped state is the root-relative cursor.
 */
final class ScanRun
{
    /**
     * @var string
     */
    private $id;

    /**
     * @var ScanScope
     */
    private $scope;

    /**
     * @var string
     */
    private $status;

    /**
     * @var ScanCursor|null
     */
    private $cursor;

    /**
     * @var ScanRoot
     */
    private $root;

    /**
     * @var string Bounded in-memory root identity (flavor + canonical).
     */
    private $root_identity;

    /**
     * @var ScanBudget
     */
    private $scan_budget;

    /**
     * @var int
     */
    private $state_version;

    /**
     * @var ScanLease|null
     */
    private $lease;

    /**
     * @var int
     */
    private $batch_count;

    /**
     * @var int
     */
    private $entries;

    /**
     * @var int
     */
    private $directories;

    /**
     * @var int
     */
    private $symlinks;

    /**
     * @var int
     */
    private $unsafe;

    /**
     * @var int
     */
    private $unreadable_entries;

    /**
     * @var int
     */
    private $unreadable_subtrees;

    /**
     * @var int
     */
    private $disappeared;

    /**
     * @var int
     */
    private $depth_cut;

    /**
     * @var bool
     */
    private $had_symlink;

    /**
     * @var bool
     */
    private $had_unsafe;

    /**
     * @var bool
     */
    private $had_unreadable_subtree;

    /**
     * @var bool
     */
    private $had_hard_limit;

    /**
     * @var bool
     */
    private $had_depth_cut;

    /**
     * @var array<string,int>
     */
    private $zone_counts;

    /**
     * @var string|null
     */
    private $failure_code;

    /**
     * @var string|null
     */
    private $limit_reason;

    /**
     * @var int|null
     */
    private $started_at;

    /**
     * @var int|null
     */
    private $updated_at;

    /**
     * @var int|null
     */
    private $completed_at;

    private function __construct()
    {
    }

    /**
     * @throws ScanRunException On malformed identity.
     */
    public static function begin(
        string $id,
        ScanScope $scope,
        ScanRoot $root,
        ScanBudget $scan_budget,
        ScanCursor $initial_cursor,
        int $now
    ): self {
        ScanId::assert_valid($id);

        if ($now < 0) {
            throw new ScanRunException('Invalid scan timestamp.');
        }

        if (!$initial_cursor->scope()->equals($scope)) {
            throw new ScanRunException('Initial cursor scope must match the run scope.');
        }

        $run                  = new self();
        $run->id              = $id;
        $run->scope           = $scope;
        $run->status          = ScanRunStatus::QUEUED;
        $run->cursor          = $initial_cursor;
        $run->root            = $root;
        $run->root_identity   = self::identity_of($root);
        $run->scan_budget     = $scan_budget;
        $run->state_version   = 1;
        $run->lease           = null;
        $run->batch_count     = 0;
        $run->entries         = 0;
        $run->directories     = 0;
        $run->symlinks        = 0;
        $run->unsafe          = 0;
        $run->unreadable_entries  = 0;
        $run->unreadable_subtrees = 0;
        $run->disappeared     = 0;
        $run->depth_cut       = 0;
        $run->had_symlink     = false;
        $run->had_unsafe      = false;
        $run->had_unreadable_subtree = false;
        $run->had_hard_limit  = false;
        $run->had_depth_cut   = false;
        $run->zone_counts     = [];
        $run->failure_code    = null;
        $run->limit_reason    = null;
        $run->started_at      = null;
        $run->updated_at      = $now;
        $run->completed_at    = null;

        return $run;
    }

    public static function identity_of(ScanRoot $root): string
    {
        return $root->flavor() . ':' . $root->canonical();
    }

    /**
     * Reconstitute a persisted run without replaying its history
     * (M5.10 durable scheduling).
     *
     * The single translation point from storage rows to domain
     * runs: every part is revalidated fail-closed (identifier,
     * scope, status, cursor chain/containment/size, lease terms,
     * counters, flags, zone bounds, failure cause, timestamp
     * shape), so a tampered or corrupt row can never become a
     * traversable run. Only null cursor accepted is on
     * COMPLETED/PARTIAL (the only states the runner seals without
     * a cursor); only FAILED carries a failure code; only
     * terminal states carry a completion stamp.
     *
     * @param array<array-key,mixed>|null $cursor_data Cursor array or null.
     * @param array<array-key,mixed> $scope_data Scope array.
     * @param array<string,mixed>|null $lease_data Lease parts or null.
     * @param array<string,int> $counters entries, directories,
     *   symlinks, unsafe, unreadable_entries, unreadable_subtrees,
     *   disappeared, depth_cut (all >= 0).
     * @param array<string,bool> $flags had_symlink, had_unsafe,
     *   had_unreadable_subtree, had_hard_limit, had_depth_cut.
     * @param array<array-key,mixed> $zone_counts Zone => count.
     *
     * @throws ScanRunException On any malformed part.
     */
    public static function reconstitute(
        string $id,
        array $scope_data,
        string $status,
        ?array $cursor_data,
        ScanRoot $root,
        ScanBudget $scan_budget,
        int $state_version,
        ?array $lease_data,
        int $batch_count,
        array $counters,
        array $flags,
        array $zone_counts,
        ?string $failure_code,
        ?string $limit_reason,
        ?int $started_at,
        ?int $updated_at,
        ?int $completed_at
    ): self {
        ScanId::assert_valid($id);

        $scope = ScanScope::from_array($scope_data);

        if (!ScanRunStatus::is_valid($status)) {
            throw new ScanRunException('Stored scan status is unknown.');
        }

        if ($cursor_data === null) {
            if ($status !== ScanRunStatus::COMPLETED && $status !== ScanRunStatus::PARTIAL) {
                throw new ScanRunException('Stored scan cursor is missing.');
            }

            $cursor = null;
        } else {
            try {
                $cursor = ScanCursor::from_array($cursor_data, $root);
            } catch (ScanRunException $exception) {
                throw new ScanRunException('Stored scan cursor failed validation.', ScanErrorCode::CURSOR_INVALID); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            }

            if (!$cursor->scope()->equals($scope)) {
                throw new ScanRunException('Stored scan cursor scope mismatch.', ScanErrorCode::CURSOR_INVALID); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            }
        }

        if ($state_version < 1 || $batch_count < 0) {
            throw new ScanRunException('Stored scan versioning is out of range.');
        }

        $lease = null;

        if ($lease_data !== null) {
            $lease = self::reconstitute_lease($lease_data);
        }

        $clean_counters = self::reconstitute_counters($counters);
        $clean_flags    = self::reconstitute_flags($flags);
        $clean_zones    = self::reconstitute_zones($zone_counts);

        if ($failure_code !== null && $failure_code === '') {
            throw new ScanRunException('Stored scan failure code is empty.');
        }

        if ($limit_reason !== null && $limit_reason === '') {
            throw new ScanRunException('Stored scan limit reason is empty.');
        }

        if ($status === ScanRunStatus::FAILED && $failure_code === null) {
            throw new ScanRunException('Stored failed scan carries no failure code.');
        }

        if ($status !== ScanRunStatus::FAILED && $failure_code !== null) {
            throw new ScanRunException('Stored non-failed scan carries a failure code.');
        }

        foreach (['started_at' => $started_at, 'updated_at' => $updated_at, 'completed_at' => $completed_at] as $field => $value) {
            if ($value !== null && $value < 0) {
                throw new ScanRunException('Stored scan timestamp is out of range.');
            }
        }

        $terminal = ScanRunStatus::is_terminal($status);

        if ($terminal && $completed_at === null) {
            throw new ScanRunException('Stored terminal scan carries no completion stamp.');
        }

        if (!$terminal && $completed_at !== null) {
            throw new ScanRunException('Stored active scan carries a completion stamp.');
        }

        if ($status === ScanRunStatus::QUEUED && $started_at !== null) {
            throw new ScanRunException('Stored queued scan carries a start stamp.');
        }

        if ($status !== ScanRunStatus::QUEUED && $started_at === null) {
            throw new ScanRunException('Stored started scan carries no start stamp.');
        }

        if ($terminal && $lease !== null) {
            throw new ScanRunException('Stored terminal scan holds a lease.');
        }

        $run                  = new self();
        $run->id              = $id;
        $run->scope           = $scope;
        $run->status          = $status;
        $run->cursor          = $cursor;
        $run->root            = $root;
        $run->root_identity   = self::identity_of($root);
        $run->scan_budget     = $scan_budget;
        $run->state_version   = $state_version;
        $run->lease           = $lease;
        $run->batch_count     = $batch_count;
        $run->entries         = $clean_counters['entries'];
        $run->directories     = $clean_counters['directories'];
        $run->symlinks        = $clean_counters['symlinks'];
        $run->unsafe          = $clean_counters['unsafe'];
        $run->unreadable_entries  = $clean_counters['unreadable_entries'];
        $run->unreadable_subtrees = $clean_counters['unreadable_subtrees'];
        $run->disappeared     = $clean_counters['disappeared'];
        $run->depth_cut       = $clean_counters['depth_cut'];
        $run->had_symlink     = $clean_flags['had_symlink'];
        $run->had_unsafe      = $clean_flags['had_unsafe'];
        $run->had_unreadable_subtree = $clean_flags['had_unreadable_subtree'];
        $run->had_hard_limit  = $clean_flags['had_hard_limit'];
        $run->had_depth_cut   = $clean_flags['had_depth_cut'];
        $run->zone_counts     = $clean_zones;
        $run->failure_code    = $failure_code;
        $run->limit_reason    = $limit_reason;
        $run->started_at      = $started_at;
        $run->updated_at      = $updated_at;
        $run->completed_at    = $completed_at;

        return $run;
    }

    /**
     * @param array<array-key,mixed> $data
     *
     * @throws ScanRunException On malformed lease parts.
     */
    private static function reconstitute_lease(array $data): ScanLease
    {
        if (!array_key_exists('token', $data)
            || !array_key_exists('generation', $data)
            || !array_key_exists('acquired_at', $data)
            || !array_key_exists('expires_at', $data)
            || !is_string($data['token'])
            || !is_int($data['generation'])
            || !is_int($data['acquired_at'])
            || !is_int($data['expires_at'])) {
            throw new ScanRunException('Stored scan lease is malformed.');
        }

        $ttl = $data['expires_at'] - $data['acquired_at'];

        if ($ttl < 1) {
            throw new ScanRunException('Stored scan lease term is out of range.');
        }

        try {
            return ScanLease::acquire($data['token'], $data['generation'], $data['acquired_at'], $ttl);
        } catch (ScanRunException $exception) {
            throw new ScanRunException('Stored scan lease failed validation.');
        }
    }

    /**
     * @param array<array-key,mixed> $counters
     *
     * @return array<string,int>
     *
     * @throws ScanRunException On malformed counters.
     */
    private static function reconstitute_counters(array $counters): array
    {
        $keys  = ['entries', 'directories', 'symlinks', 'unsafe', 'unreadable_entries', 'unreadable_subtrees', 'disappeared', 'depth_cut'];
        $clean = [];

        foreach ($keys as $key) {
            if (!array_key_exists($key, $counters) || !is_int($counters[$key]) || $counters[$key] < 0) {
                throw new ScanRunException('Stored scan counters are malformed.');
            }

            $clean[$key] = $counters[$key];
        }

        return $clean;
    }

    /**
     * @param array<array-key,mixed> $flags
     *
     * @return array<string,bool>
     *
     * @throws ScanRunException On malformed flags.
     */
    private static function reconstitute_flags(array $flags): array
    {
        $keys  = ['had_symlink', 'had_unsafe', 'had_unreadable_subtree', 'had_hard_limit', 'had_depth_cut'];
        $clean = [];

        foreach ($keys as $key) {
            if (!array_key_exists($key, $flags) || !is_bool($flags[$key])) {
                throw new ScanRunException('Stored scan coverage flags are malformed.');
            }

            $clean[$key] = $flags[$key];
        }

        return $clean;
    }

    /**
     * @param array<array-key,mixed> $zone_counts
     *
     * @return array<string,int>
     *
     * @throws ScanRunException On malformed zone counts.
     */
    private static function reconstitute_zones(array $zone_counts): array
    {
        if (count($zone_counts) > 32) {
            throw new ScanRunException('Stored scan zone counts exceed the bound.');
        }

        $clean = [];

        foreach ($zone_counts as $zone => $count) {
            if (!is_string($zone) || !ScanZone::is_valid($zone) || !is_int($count) || $count < 0) {
                throw new ScanRunException('Stored scan zone counts are malformed.');
            }

            $clean[$zone] = $count;
        }

        return $clean;
    }

    /**
     * @throws ScanRunException On illegal transitions.
     */
    public function transition(string $to, int $now): self
    {
        ScanRunStatus::assert_transition($this->status, $to);

        $next = clone $this;

        $next->status        = $to;
        $next->state_version = $this->state_version + 1;
        $next->updated_at    = $now;

        if ($next->started_at === null && ($to === ScanRunStatus::RUNNING || ScanRunStatus::is_terminal($to))) {
            $next->started_at = $now;
        }

        if (ScanRunStatus::is_terminal($to)) {
            $next->completed_at = $now;
            $next->lease        = null;
        }

        return $next;
    }

    public function with_lease(?ScanLease $lease): self
    {
        $next = clone $this;

        $next->lease         = $lease;
        $next->state_version = $this->state_version + 1;

        return $next;
    }

    /**
     * Merge one published batch: counters grow monotonically, flags
     * latch forever, the first limit reason sticks, zone counts
     * merge, cursor advances.
     *
     * @param array<array-key,mixed> $deltas emitted, directories,
     *   symlinks, unsafe, unreadable, disappeared, depth_cut,
     *   dir_unreadable, dir_disappeared (all >= 0).
     * @param array<array-key,mixed> $zone_counts Batch zone counts.
     *
     * @throws ScanRunException On malformed accounting.
     */
    public function with_progress(
        array $deltas,
        array $zone_counts,
        ?ScanCursor $cursor,
        bool $hard_limit,
        ?string $limit_candidate,
        int $now
    ): self {
        $keys         = ['emitted', 'directories', 'symlinks', 'unsafe', 'unreadable', 'disappeared', 'depth_cut', 'dir_unreadable', 'dir_disappeared'];
        $clean_deltas = [];

        foreach ($keys as $key) {
            if (!array_key_exists($key, $deltas)) {
                throw new ScanRunException('Malformed batch accounting.');
            }

            $value = $deltas[$key];

            if (!is_int($value) || $value < 0) {
                throw new ScanRunException('Malformed batch accounting.');
            }

            $clean_deltas[$key] = $value;
        }

        if (count($zone_counts) > 32) {
            throw new ScanRunException('Zone counts exceed the bound.');
        }

        $clean_zones = [];

        foreach ($zone_counts as $zone => $count) {
            if (!is_string($zone) || !ScanZone::is_valid($zone) || !is_int($count) || $count < 0) {
                throw new ScanRunException('Malformed zone counts.');
            }

            $clean_zones[$zone] = $count;
        }

        if ($cursor !== null && !$cursor->scope()->equals($this->scope)) {
            throw new ScanRunException('Cursor scope must match the run scope.');
        }

        $next = clone $this;

        $next->entries             = $this->entries + $clean_deltas['emitted'];
        $next->directories         = $this->directories + $clean_deltas['directories'];
        $next->symlinks            = $this->symlinks + $clean_deltas['symlinks'];
        $next->unsafe              = $this->unsafe + $clean_deltas['unsafe'];
        $next->unreadable_entries  = $this->unreadable_entries + $clean_deltas['unreadable'] + $clean_deltas['dir_unreadable'];
        $next->unreadable_subtrees = $this->unreadable_subtrees + $clean_deltas['dir_unreadable'];
        $next->disappeared         = $this->disappeared + $clean_deltas['disappeared'] + $clean_deltas['dir_disappeared'];
        $next->depth_cut           = $this->depth_cut + $clean_deltas['depth_cut'];

        $next->had_symlink           = $this->had_symlink || $clean_deltas['symlinks'] > 0;
        $next->had_unsafe            = $this->had_unsafe || $clean_deltas['unsafe'] > 0;
        $next->had_unreadable_subtree = $this->had_unreadable_subtree || $clean_deltas['dir_unreadable'] > 0;
        $next->had_hard_limit        = $this->had_hard_limit || $hard_limit;
        $next->had_depth_cut         = $this->had_depth_cut || $clean_deltas['depth_cut'] > 0;

        foreach ($clean_zones as $zone => $count) {
            if (!isset($next->zone_counts[$zone])) {
                $next->zone_counts[$zone] = 0;
            }

            $next->zone_counts[$zone] += $count;
        }

        $next->cursor       = $cursor;
        $next->batch_count  = $this->batch_count + 1;
        $next->updated_at   = $now;
        $next->state_version = $this->state_version + 1;

        if ($next->limit_reason === null && $limit_candidate !== null) {
            $next->limit_reason = $limit_candidate;
        }

        return $next;
    }

    /**
     * Terminal failure in a single version bump (transition + cause).
     *
     * The lease is preserved on the failed instance: the repository
     * lease-match must still recognize the publisher, and the runner
     * releases the lease after the failed state is stored.
     *
     * @throws ScanRunException On illegal transitions or empty codes.
     */
    public function fail(string $failure_code, ?string $limit_reason, int $now): self
    {
        if ($failure_code === '') {
            throw new ScanRunException('Failure code must not be empty.');
        }

        ScanRunStatus::assert_transition($this->status, ScanRunStatus::FAILED);

        $next = clone $this;

        $next->status         = ScanRunStatus::FAILED;
        $next->failure_code   = $failure_code;
        $next->limit_reason   = $limit_reason;
        $next->state_version  = $this->state_version + 1;
        $next->updated_at     = $now;
        $next->completed_at   = $now;

        if ($next->started_at === null) {
            $next->started_at = $now;
        }

        return $next;
    }

    /**
     * Terminal non-failure close (COMPLETED / PARTIAL) with an
     * optional retained limit reason. Coverage flags are read by the
     * runner to choose between the two — this method only seals.
     *
     * The lease is preserved for the same reason as fail(): release
     * happens after the terminal state is stored.
     *
     * @throws ScanRunException On illegal transitions.
     */
    public function finish(string $status, ?string $limit_reason, int $now): self
    {
        if ($status !== ScanRunStatus::COMPLETED && $status !== ScanRunStatus::PARTIAL) {
            throw new ScanRunException('Finish accepts only COMPLETED or PARTIAL.');
        }

        ScanRunStatus::assert_transition($this->status, $status);

        $next = clone $this;

        $next->status        = $status;
        $next->limit_reason  = $limit_reason;
        $next->state_version = $this->state_version + 1;
        $next->updated_at    = $now;
        $next->completed_at  = $now;
        $next->cursor        = null;

        if ($next->started_at === null) {
            $next->started_at = $now;
        }

        return $next;
    }

    public function id(): string
    {
        return $this->id;
    }

    public function scope(): ScanScope
    {
        return $this->scope;
    }

    public function status(): string
    {
        return $this->status;
    }

    public function cursor(): ?ScanCursor
    {
        return $this->cursor;
    }

    public function root(): ScanRoot
    {
        return $this->root;
    }

    public function root_identity(): string
    {
        return $this->root_identity;
    }

    public function scan_budget(): ScanBudget
    {
        return $this->scan_budget;
    }

    public function state_version(): int
    {
        return $this->state_version;
    }

    public function lease(): ?ScanLease
    {
        return $this->lease;
    }

    public function batch_count(): int
    {
        return $this->batch_count;
    }

    public function entries(): int
    {
        return $this->entries;
    }

    public function directories(): int
    {
        return $this->directories;
    }

    public function symlinks(): int
    {
        return $this->symlinks;
    }

    public function unsafe_targets(): int
    {
        return $this->unsafe;
    }

    public function unreadable_entries(): int
    {
        return $this->unreadable_entries;
    }

    public function unreadable_subtrees(): int
    {
        return $this->unreadable_subtrees;
    }

    public function disappeared(): int
    {
        return $this->disappeared;
    }

    public function depth_cut(): int
    {
        return $this->depth_cut;
    }

    public function had_symlink(): bool
    {
        return $this->had_symlink;
    }

    public function had_unsafe(): bool
    {
        return $this->had_unsafe;
    }

    public function had_unreadable_subtree(): bool
    {
        return $this->had_unreadable_subtree;
    }

    public function had_hard_limit(): bool
    {
        return $this->had_hard_limit;
    }

    public function had_depth_cut(): bool
    {
        return $this->had_depth_cut;
    }

    /**
     * @return array<string,int>
     */
    public function zone_counts(): array
    {
        return $this->zone_counts;
    }

    public function failure_code(): ?string
    {
        return $this->failure_code;
    }

    public function limit_reason(): ?string
    {
        return $this->limit_reason;
    }

    public function started_at(): ?int
    {
        return $this->started_at;
    }

    public function updated_at(): ?int
    {
        return $this->updated_at;
    }

    public function completed_at(): ?int
    {
        return $this->completed_at;
    }

    /**
     * Whether any accumulated evidence forbids a clean COMPLETED.
     */
    public function has_coverage_gap(): bool
    {
        return $this->had_symlink
            || $this->had_unsafe
            || $this->had_unreadable_subtree
            || $this->had_hard_limit
            || $this->had_depth_cut;
    }
}
