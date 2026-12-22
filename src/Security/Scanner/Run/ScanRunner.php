<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

use Kumaro\Shield\Security\Scanner\Filesystem\DirectoryListing;
use Kumaro\Shield\Security\Scanner\Filesystem\FilesystemReader;
use Kumaro\Shield\Security\Scanner\Filesystem\PathNormalizer;
use Kumaro\Shield\Security\Scanner\Filesystem\ScanRoot;
use Kumaro\Shield\Security\Scanner\Filesystem\ZoneResolver;
use Kumaro\Shield\Security\Scanner\Inventory\CursorBatchOutcome;
use Kumaro\Shield\Security\Scanner\Inventory\FilesystemWalker;
use Kumaro\Shield\Security\Scanner\Inventory\InventoryResult;
use Kumaro\Shield\Security\Scanner\Inventory\ScanBudget;

/**
 * Bounded scan-run orchestrator (M5.3 foundation).
 *
 * Executes one batch at a time: load, gate, lease, run, merge,
 * decide, publish, release. Read-only against the filesystem (all
 * traversal through M5.2 primitives — never a shortcut around
 * containment), metadata only, no contents, no writes, no hooks,
 * no cron, no HTTP, no events.
 *
 * Trust rules, pinned by tests:
 * - a resume cursor is position, never authority: scope, seeds,
 *   root identity and budgets rebind from the run every batch;
 * - every batch revalidates containment freshly (M5.2A gate runs
 *   inside each resumed walk; a directory turned junction between
 *   batches refuses on its new canonical target);
 * - terminal COMPLETED requires a drained scope with zero
 *   accumulated coverage gaps; anything less is PARTIAL, and
 *   failures are FAILED — never convenience statuses;
 * - stale workers lose CAS/lease races; cancellation is terminal
 *   and never resurrects;
 * - crash-before-publish repeats work (cursor never advances
 *   unpublished), so future consumers must be idempotent or keyed
 *   by scan/path/evidence — duplication is preferred over omission.
 */
final class ScanRunner
{
    /**
     * Per-batch emission stop: ~500 metadata nodes (≈ a few thousand
     * syscalls with the M5.2A canonical gate) complete in low seconds
     * on modest shared hosting — far inside the 300s lease and
     * typical 30–120s execution caps — while keeping retained batch
     * entries (cap-bounded) memory-flat.
     */
    public const DEFAULT_BATCH_MAX_ENTRIES = 500;

    public const DEFAULT_BATCH_MAX_DIRECTORIES = 500;

    /**
     * Whole-scan resumption ceiling: 5000 batches × 500 entries =
     * 2.5M entries, orders above legitimate sites, bounding
     * attacker-driven live growth from endless PAUSED. Past it the
     * run closes PARTIAL/HARD_LIMIT instead of looping forever.
     */
    public const DEFAULT_MAX_BATCHES = 5000;

    /**
     * Long enough for one batch (seconds of work), short enough for
     * crash recovery (minutes, not hours). No mid-batch renewal:
     * batches are expected to finish well inside the window.
     */
    public const DEFAULT_LEASE_TTL_SECONDS = 300;

    public const LIMIT_UNREADABLE_SUBTREE = 'unreadable_subtree';

    /**
     * @var FilesystemReader
     */
    private $reader;

    /**
     * @var ScanRoot
     */
    private $root;

    /**
     * @var ZoneResolver
     */
    private $resolver;

    /**
     * @var ScanBudget
     */
    private $scan_budget;

    /**
     * @var ScanRunRepository
     */
    private $repository;

    /**
     * @var Clock
     */
    private $clock;

    /**
     * @var int
     */
    private $batch_max_entries;

    /**
     * @var int
     */
    private $batch_max_directories;

    /**
     * @var int
     */
    private $max_batches;

    /**
     * @var int
     */
    private $lease_ttl_seconds;

    /**
     * @throws ScanRunException On non-positive budgets.
     */
    public function __construct(
        FilesystemReader $reader,
        ScanRoot $root,
        ZoneResolver $resolver,
        ScanBudget $scan_budget,
        ScanRunRepository $repository,
        Clock $clock,
        int $batch_max_entries = self::DEFAULT_BATCH_MAX_ENTRIES,
        int $batch_max_directories = self::DEFAULT_BATCH_MAX_DIRECTORIES,
        int $max_batches = self::DEFAULT_MAX_BATCHES,
        int $lease_ttl_seconds = self::DEFAULT_LEASE_TTL_SECONDS
    ) {
        if ($batch_max_entries < 1 || $batch_max_directories < 1 || $max_batches < 1 || $lease_ttl_seconds < 1) {
            throw new ScanRunException('Scan runner budgets must be positive integers.');
        }

        $this->reader                = $reader;
        $this->root                  = $root;
        $this->resolver              = $resolver;
        $this->scan_budget           = $scan_budget;
        $this->repository            = $repository;
        $this->clock                 = $clock;
        $this->batch_max_entries     = $batch_max_entries;
        $this->batch_max_directories = $batch_max_directories;
        $this->max_batches           = $max_batches;
        $this->lease_ttl_seconds     = $lease_ttl_seconds;
    }

    public function batch_max_entries(): int
    {
        return $this->batch_max_entries;
    }

    public function batch_max_directories(): int
    {
        return $this->batch_max_directories;
    }

    public function max_batches(): int
    {
        return $this->max_batches;
    }

    public function lease_ttl_seconds(): int
    {
        return $this->lease_ttl_seconds;
    }

    public function get(string $id): ?ScanRun
    {
        return $this->repository->get($id);
    }

    /**
     * Open a scan over a trusted scope (no filesystem paths in).
     *
     * @throws ScanRunException SCOPE_UNAVAILABLE when the scope has
     *   no resolvable subtree roots or a seed is not listable now.
     * @throws ScanRunException SCOPE_BUSY when an active run already
     *   exists for the scope (single-active gate, M5.10).
     * @throws \Exception When the system CSPRNG fails.
     */
    public function begin_scope(ScanScope $scope): ScanRun
    {
        $seeds = $this->resolve_seeds($scope);

        if ($seeds === []) {
            throw new ScanRunException('Scan scope has no traversable roots.', ScanErrorCode::SCOPE_UNAVAILABLE); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }

        foreach ($seeds as $seed) {
            if (!$this->seed_listable($seed)) {
                throw new ScanRunException('Scan scope seed is not listable.', ScanErrorCode::SCOPE_UNAVAILABLE); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            }
        }

        $now    = $this->clock->now();
        $cursor = ScanCursor::create($scope, 0, [['dir' => $seeds[0], 'after' => null]], $this->root);
        $run    = ScanRun::begin(ScanId::generate(), $scope, $this->root, $this->scan_budget, $cursor, $now);

        $this->repository->create($run);

        return $run;
    }

    /**
     * Execute exactly one bounded batch for a scan.
     *
     * @param callable|null $emit Optional streaming consumer
     *   `function(FileInventoryEntry): void`; a throw fails the batch
     *   loudly without advancing the cursor or run state.
     */
    public function run_next_batch(string $scan_id, ?callable $emit = null, ?ScanRoot $current_root = null): ScanBatchResult
    {
        ScanId::assert_valid($scan_id);

        $batch_start = $this->clock->now();
        $run         = $this->repository->get($scan_id);

        if ($run === null) {
            return ScanBatchResult::rejected($scan_id, 'unknown', ScanErrorCode::RUN_NOT_FOUND, 0);
        }

        $version = $run->state_version();
        $status  = $run->status();

        if ($status === ScanRunStatus::CANCELLED) {
            return ScanBatchResult::rejected($scan_id, $status, ScanErrorCode::RUN_CANCELLED, $version);
        }

        if (ScanRunStatus::is_terminal($status)) {
            return ScanBatchResult::rejected($scan_id, $status, ScanErrorCode::STATE_CONFLICT, $version);
        }

        if ($run->batch_count() >= $this->max_batches) {
            return $this->publish_hard_limit($run, $batch_start);
        }

        $now   = $this->clock->now();
        $lease = $run->lease();

        if ($status === ScanRunStatus::RUNNING) {
            // Adopt only crashed work: a live lease means a worker is
            // genuinely active elsewhere.
            if ($lease !== null && $lease->is_live($now)) {
                return ScanBatchResult::rejected($scan_id, $status, ScanErrorCode::LEASE_BUSY, $version);
            }
        } elseif ($lease !== null && $lease->is_live($now)) {
            return ScanBatchResult::rejected($scan_id, $status, ScanErrorCode::LEASE_BUSY, $version);
        }

        $current = $current_root === null ? $run->root() : $current_root;

        if (ScanRun::identity_of($current) !== $run->root_identity()) {
            return $this->publish_failure($run, ScanErrorCode::ROOT_CHANGED, null, $batch_start);
        }

        $cursor = $run->cursor();

        if ($cursor === null) {
            return $this->publish_failure($run, ScanErrorCode::INTERNAL_INVARIANT, null, $batch_start);
        }

        try {
            $seeds = $this->resolve_seeds($run->scope());
            $this->assert_cursor_authority($run, $cursor, $seeds);
        } catch (ScanRunException $exception) {
            return $this->publish_failure($run, ScanErrorCode::CURSOR_INVALID, null, $batch_start);
        }

        if (!$cursor->scope()->equals($run->scope())) {
            return $this->publish_failure($run, ScanErrorCode::CURSOR_INVALID, null, $batch_start);
        }

        if ($cursor->seed_index() >= count($seeds)) {
            return $this->publish_failure($run, ScanErrorCode::CURSOR_INVALID, null, $batch_start);
        }

        // Root presence probe: one listing per batch, so root loss
        // between batches fails instead of draining a ghost.
        $root_probe = $this->reader->list_names($current->canonical());

        if (!$root_probe->is_ok()) {
            $limit = $root_probe->status() === DirectoryListing::STATUS_DISAPPEARED
                ? InventoryResult::LIMIT_ROOT_DISAPPEARED
                : InventoryResult::LIMIT_ROOT_UNREADABLE;

            return $this->publish_failure($run, ScanErrorCode::ROOT_LOST, $limit, $batch_start);
        }

        $token      = ScanId::generate();
        $generation = $lease === null ? 1 : $lease->generation() + 1;
        $new_lease  = ScanLease::acquire($token, $generation, $now, $this->lease_ttl_seconds);

        try {
            $this->repository->acquire_lease($scan_id, $new_lease, $version);
        } catch (ScanRunException $exception) {
            return ScanBatchResult::rejected($scan_id, $status, $exception->error_code(), $version);
        }

        $fresh = $this->repository->get($scan_id);

        if ($fresh === null) {
            return ScanBatchResult::rejected($scan_id, 'unknown', ScanErrorCode::RUN_NOT_FOUND, $version);
        }

        $fresh_status = $fresh->status();

        if ($fresh_status !== ScanRunStatus::QUEUED
            && $fresh_status !== ScanRunStatus::PAUSED
            && !($fresh_status === ScanRunStatus::RUNNING && $this->adoptable($fresh, $now))) {
            $this->guarded_release($scan_id, $token, $generation, $fresh->state_version());

            if ($fresh_status === ScanRunStatus::CANCELLED) {
                return ScanBatchResult::rejected($scan_id, $fresh_status, ScanErrorCode::RUN_CANCELLED, $fresh->state_version());
            }

            return ScanBatchResult::rejected($scan_id, $fresh_status, ScanErrorCode::STATE_CONFLICT, $fresh->state_version());
        }

        try {
            // An adoptable RUNNING run is already running: resume
            // without a redundant transition (RUNNING -> RUNNING is
            // illegal by design).
            $running = $fresh_status === ScanRunStatus::RUNNING
                ? $fresh
                : $fresh->transition(ScanRunStatus::RUNNING, $now);
            $this->repository->save($running, $fresh->state_version());
        } catch (ScanRunException $exception) {
            $this->guarded_release($scan_id, $token, $generation, $fresh->state_version());

            return ScanBatchResult::rejected($scan_id, $fresh_status, $exception->error_code(), $fresh->state_version());
        }

        return $this->execute_under_lease($running, $seeds, $cursor, $new_lease, $emit, $batch_start);
    }

    /**
     * Cancel a scan (terminal; never resurrects).
     *
     * @throws ScanRunException On unknown runs or finished states.
     */
    public function cancel(string $scan_id): ScanRun
    {
        ScanId::assert_valid($scan_id);

        $run = $this->repository->get($scan_id);

        if ($run === null) {
            throw new ScanRunException('Scan run not found.', ScanErrorCode::RUN_NOT_FOUND); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }

        return $this->repository->cancel($scan_id, $run->state_version());
    }

    /**
     * @return string[] Root-relative seed subtrees, [] when the scope
     *   cannot be expressed as subtrees (fail closed).
     */
    private function resolve_seeds(ScanScope $scope): array
    {
        if ($scope->type() === ScanScope::TYPE_FULL) {
            return [''];
        }

        $zone = $scope->zone_name();

        if (!is_string($zone)) {
            return [];
        }

        return $this->resolver->roots_for_zone($zone);
    }

    private function seed_listable(string $seed): bool
    {
        try {
            $absolute = $seed === '' ? $this->root->canonical() : $this->root->resolve_relative($seed)->absolute();
        } catch (\InvalidArgumentException $exception) {
            return false;
        } catch (\RuntimeException $exception) {
            return false;
        }

        return $this->reader->list_names($absolute)->is_ok();
    }

    /**
     * Bind a cursor to run authority: same scope, live seed index,
     * every frame inside the run's seeds, spine within the depth
     * budget. Anything else is CURSOR_INVALID before traversal.
     *
     * @param string[] $seeds
     *
     * @throws ScanRunException On authority violations.
     */
    private function assert_cursor_authority(ScanRun $run, ScanCursor $cursor, array $seeds): void
    {
        if (!$cursor->scope()->equals($run->scope())) {
            throw new ScanRunException('Cursor scope must match the run scope.');
        }

        if ($cursor->seed_index() >= count($seeds)) {
            throw new ScanRunException('Cursor seed index out of range.');
        }

        if (count($cursor->frames()) > $run->scan_budget()->max_depth() + 1) {
            throw new ScanRunException('Cursor spine exceeds the depth budget.');
        }

        foreach ($cursor->frames() as $frame) {
            if (!$this->frame_in_seeds($frame['dir'], $seeds)) {
                throw new ScanRunException('Cursor frame escapes the run scope.');
            }
        }
    }

    /**
     * @param string[] $seeds
     */
    private function frame_in_seeds(string $dir, array $seeds): bool
    {
        $fold = $this->root->flavor() === PathNormalizer::FLAVOR_WINDOWS;

        foreach ($seeds as $seed) {
            if ($seed === '') {
                return true;
            }

            $candidate = $dir;
            $prefix    = $seed;

            if ($fold) {
                $candidate = strtolower($candidate);
                $prefix    = strtolower($prefix);
            }

            if ($candidate === $prefix || strpos($candidate, $prefix . '/') === 0) {
                return true;
            }
        }

        return false;
    }

    private function adoptable(ScanRun $run, int $now): bool
    {
        $lease = $run->lease();

        return $lease === null || !$lease->is_live($now);
    }

    private function guarded_release(string $scan_id, string $token, int $generation, int $expected_version): void
    {
        try {
            $this->repository->release_lease($scan_id, $token, $generation, $expected_version);
        } catch (ScanRunException $exception) {
            // The lease already moved on (cancel/steal path): nothing
            // ours left to release.
        }
    }

    private function publish_failure(ScanRun $run, string $code, ?string $limit_reason, int $batch_start): ScanBatchResult
    {
        $now     = $this->clock->now();
        $version = $run->state_version();
        $lease   = $run->lease();

        if ($lease !== null && $lease->is_live($now)) {
            return ScanBatchResult::rejected($run->id(), $run->status(), ScanErrorCode::LEASE_BUSY, $version);
        }

        try {
            $failed = $run->fail($code, $limit_reason, $now);
            $this->repository->save($failed, $version);
        } catch (ScanRunException $exception) {
            return ScanBatchResult::rejected($run->id(), $run->status(), $exception->error_code(), $version);
        }

        return new ScanBatchResult(
            $run->id(),
            ScanRunStatus::FAILED,
            null,
            [
                'emitted'     => 0,
                'directories' => 0,
                'symlinks'    => 0,
                'unsafe'      => 0,
                'unreadable'  => 0,
                'disappeared' => 0,
                'depth_cut'   => 0,
            ],
            $limit_reason,
            $code,
            $failed->state_version(),
            $failed->batch_count(),
            $this->duration($batch_start)
        );
    }

    private function publish_hard_limit(ScanRun $run, int $batch_start): ScanBatchResult
    {
        $now     = $this->clock->now();
        $version = $run->state_version();
        $lease   = $run->lease();

        if ($lease !== null && $lease->is_live($now)) {
            return ScanBatchResult::rejected($run->id(), $run->status(), ScanErrorCode::LEASE_BUSY, $version);
        }

        try {
            $advanced = $run->with_progress(self::zero_deltas(), [], null, true, ScanErrorCode::HARD_LIMIT, $now);
            $terminal = $advanced->finish(ScanRunStatus::PARTIAL, ScanErrorCode::HARD_LIMIT, $now);
            $this->repository->save($terminal, $version);
        } catch (ScanRunException $exception) {
            return ScanBatchResult::rejected($run->id(), $run->status(), $exception->error_code(), $version);
        }

        return new ScanBatchResult(
            $run->id(),
            ScanRunStatus::PARTIAL,
            null,
            self::zero_deltas(),
            ScanErrorCode::HARD_LIMIT,
            null,
            $terminal->state_version(),
            $terminal->batch_count(),
            $this->duration($batch_start)
        );
    }

    /**
     * @return array<string,int>
     */
    private static function zero_deltas(): array
    {
        return [
            'emitted'         => 0,
            'directories'     => 0,
            'symlinks'        => 0,
            'unsafe'          => 0,
            'unreadable'      => 0,
            'disappeared'     => 0,
            'depth_cut'       => 0,
            'dir_unreadable'  => 0,
            'dir_disappeared' => 0,
        ];
    }

    /**
     * Walk current and remaining seeds inside one batch cap, merge,
     * decide, publish, release.
     *
     * @param string[] $seeds
     */
    private function execute_under_lease(
        ScanRun $running,
        array $seeds,
        ScanCursor $cursor,
        ScanLease $lease,
        ?callable $emit,
        int $batch_start
    ): ScanBatchResult {
        $now             = $this->clock->now();
        $version         = $running->state_version();
        $scan_id         = $running->id();
        $accumulated     = self::zero_deltas();
        $merged_zones    = [];
        $limit_candidate = null;
        $hard_cap        = false;
        $seed_index      = $cursor->seed_index();
        $frames          = $this->cursor_frame_arrays($cursor);
        $terminal_fail   = null;
        $next_cursor     = null;
        $paused          = false;

        $walker = new FilesystemWalker($this->reader, $running->root(), $this->resolver, $running->scan_budget());

        while (true) {
            $remaining_entries = $this->batch_max_entries - $accumulated['emitted'];
            $remaining_dirs    = $this->batch_max_directories - $accumulated['directories'];

            if ($remaining_entries < 1 || $remaining_dirs < 1) {
                $paused = true;

                try {
                    $next_cursor = ScanCursor::create($running->scope(), $seed_index, $frames, $running->root());
                } catch (ScanRunException $exception) {
                    $terminal_fail = ScanErrorCode::INTERNAL_INVARIANT;
                    $paused        = false;

                    break;
                }

                break;
            }

            $outcome = $walker->walk_from_cursor(
                $frames,
                $running->scan_budget(),
                $running->entries() + $accumulated['emitted'],
                $running->directories() + $accumulated['directories'],
                $remaining_entries,
                $remaining_dirs,
                $seeds,
                $emit
            );

            $this->merge_tally($accumulated, $outcome->tally());
            $this->merge_zones($merged_zones, $outcome->zone_counts());

            $stopped = $outcome->stopped();

            if ($stopped === CursorBatchOutcome::STOP_ROOT_LOST) {
                $terminal_fail = ScanErrorCode::ROOT_LOST;

                break;
            }

            if ($stopped === CursorBatchOutcome::STOP_CALLBACK_FAILED) {
                $terminal_fail = ScanErrorCode::CALLBACK_FAILED;

                break;
            }

            if ($stopped === CursorBatchOutcome::STOP_ENTRY_LIMIT
                || $stopped === CursorBatchOutcome::STOP_DIRECTORY_LIMIT) {
                $limit_candidate = $stopped;
                // Whole-scan safety cap: terminal PARTIAL, never pause.
                $hard_cap = true;

                break;
            }

            if ($stopped === CursorBatchOutcome::STOP_BATCH_CAP) {
                $next_frames = $outcome->next_frames();

                if ($next_frames === null || $next_frames === []) {
                    // Seed evaporated exactly at the pause point:
                    // treat the seed as done and move on.
                    if (!$this->advance_seed($seeds, $seed_index, $frames)) {
                        break;
                    }

                    continue;
                }

                $paused = true;

                try {
                    $next_cursor = ScanCursor::create($running->scope(), $seed_index, $next_frames, $running->root());
                } catch (ScanRunException $exception) {
                    $terminal_fail = ScanErrorCode::INTERNAL_INVARIANT;
                    $paused        = false;

                    break;
                }

                break;
            }

            // Seed drained: advance or finish.
            if (!$this->advance_seed($seeds, $seed_index, $frames)) {
                break;
            }
        }

        if ($limit_candidate === null) {
            $limit_candidate = $this->derive_limit_candidate($accumulated);
        }

        if ($terminal_fail !== null) {
            return $this->save_failure($running, $version, $lease, $terminal_fail, null, $accumulated, $batch_start);
        }

        // First-batch empty-scope guard: a scope that cannot even
        // list its seed on first touch fails instead of reporting a
        // hollow COMPLETED.
        $guard_index = $seed_index < count($seeds) ? $seed_index : count($seeds) - 1;

        if (!$paused
            && $running->batch_count() === 0
            && $accumulated['emitted'] === 0
            && !$this->scope_had_coverage($running, $accumulated)
            && !$this->seed_listable($seeds[$guard_index])) {
            return $this->save_failure($running, $version, $lease, ScanErrorCode::SCOPE_LOST, null, $accumulated, $batch_start);
        }

        try {
            if ($paused && $next_cursor !== null) {
                $advanced = $running->with_progress($accumulated, $merged_zones, $next_cursor, false, $limit_candidate, $now);
                $moved    = $advanced->transition(ScanRunStatus::PAUSED, $now);
                $this->repository->save($moved, $version);
                $this->guarded_release($scan_id, $lease->token(), $lease->generation(), $moved->state_version());

                return $this->batch_result($moved, $next_cursor, $accumulated, null, null, $batch_start);
            }

            $advanced = $running->with_progress($accumulated, $merged_zones, null, $hard_cap, $limit_candidate, $now);

            if ($advanced->has_coverage_gap()) {
                $terminal = $advanced->finish(ScanRunStatus::PARTIAL, $advanced->limit_reason(), $now);
                $this->repository->save($terminal, $version);
                $this->guarded_release($scan_id, $lease->token(), $lease->generation(), $terminal->state_version());

                return $this->batch_result($terminal, null, $accumulated, $terminal->limit_reason(), null, $batch_start);
            }

            $terminal = $advanced->finish(ScanRunStatus::COMPLETED, null, $now);
            $this->repository->save($terminal, $version);
            $this->guarded_release($scan_id, $lease->token(), $lease->generation(), $terminal->state_version());

            return $this->batch_result($terminal, null, $accumulated, null, null, $batch_start);
        } catch (ScanRunException $exception) {
            $this->guarded_release($scan_id, $lease->token(), $lease->generation(), $version);

            return ScanBatchResult::rejected($scan_id, $running->status(), $exception->error_code(), $version);
        }
    }

    /**
     * @return array<int,mixed>
     */
    private function cursor_frame_arrays(ScanCursor $cursor): array
    {
        $out = [];

        foreach ($cursor->frames() as $frame) {
            $out[] = ['dir' => $frame['dir'], 'after' => $frame['after']];
        }

        return $out;
    }

    /**
     * Move to the next seed; false when no seeds remain.
     *
     * @param string[] $seeds
     * @param int $seed_index By-ref.
     * @param array<int,mixed> $frames By-ref, reset to the next seed.
     */
    private function advance_seed(array $seeds, int &$seed_index, array &$frames): bool
    {
        $seed_index++;

        if ($seed_index >= count($seeds)) {
            return false;
        }

        $frames = [['dir' => $seeds[$seed_index], 'after' => null]];

        return true;
    }

    /**
     * @param array<string,int> $into
     * @param array<string,int> $delta
     */
    private function merge_tally(array &$into, array $delta): void
    {
        foreach ($delta as $key => $value) {
            if (!array_key_exists($key, $into)) {
                $into[$key] = 0;
            }

            $into[$key] += $value;
        }
    }

    /**
     * @param array<string,int> $into
     * @param array<string,int> $delta
     */
    private function merge_zones(array &$into, array $delta): void
    {
        foreach ($delta as $zone => $count) {
            if (!isset($into[$zone])) {
                $into[$zone] = 0;
            }

            $into[$zone] += $count;
        }
    }

    /**
     * @param array<string,int> $accumulated
     */
    private function derive_limit_candidate(array $accumulated): ?string
    {
        if ($accumulated['symlinks'] > 0) {
            return 'symlink_skipped';
        }

        if ($accumulated['unsafe'] > 0) {
            return 'unsafe_target';
        }

        if ($accumulated['dir_unreadable'] > 0) {
            return self::LIMIT_UNREADABLE_SUBTREE;
        }

        if ($accumulated['depth_cut'] > 0) {
            return 'depth_limit';
        }

        return null;
    }

    /**
     * @param array<string,int> $accumulated
     */
    private function scope_had_coverage(ScanRun $run, array $accumulated): bool
    {
        // Vanished/unreadable FILES are classified outcomes, not lost
        // scope: only subtree-level loss counts here, so a raced
        // first batch still completes honestly when its seed exists.
        return $run->has_coverage_gap()
            || $accumulated['symlinks'] > 0
            || $accumulated['unsafe'] > 0
            || $accumulated['dir_unreadable'] > 0
            || $accumulated['depth_cut'] > 0;
    }

    /**
     * @param array<string,int> $accumulated
     */
    private function save_failure(
        ScanRun $running,
        int $version,
        ScanLease $lease,
        string $code,
        ?string $limit_reason,
        array $accumulated,
        int $batch_start
    ): ScanBatchResult {
        try {
            $failed = $running->fail($code, $limit_reason, $this->clock->now());
            $this->repository->save($failed, $version);
            $this->guarded_release($running->id(), $lease->token(), $lease->generation(), $failed->state_version());

            return $this->batch_result($failed, null, $accumulated, $limit_reason, $code, $batch_start);
        } catch (ScanRunException $exception) {
            $this->guarded_release($running->id(), $lease->token(), $lease->generation(), $version);

            return ScanBatchResult::rejected($running->id(), $running->status(), $exception->error_code(), $version);
        }
    }

    /**
     * @param array<string,int> $accumulated
     */
    private function batch_result(
        ScanRun $run,
        ?ScanCursor $next_cursor,
        array $accumulated,
        ?string $limit_reason,
        ?string $failure_code,
        int $batch_start
    ): ScanBatchResult {
        return new ScanBatchResult(
            $run->id(),
            $run->status(),
            $next_cursor === null ? null : $next_cursor->to_array(),
            [
                'emitted'     => $accumulated['emitted'],
                'directories' => $accumulated['directories'],
                'symlinks'    => $accumulated['symlinks'],
                'unsafe'      => $accumulated['unsafe'],
                'unreadable'  => $accumulated['unreadable'] + $accumulated['dir_unreadable'],
                'disappeared' => $accumulated['disappeared'] + $accumulated['dir_disappeared'],
                'depth_cut'   => $accumulated['depth_cut'],
            ],
            $limit_reason,
            $failure_code,
            $run->state_version(),
            $run->batch_count(),
            $this->duration($batch_start)
        );
    }

    private function duration(int $batch_start): int
    {
        $elapsed = $this->clock->now() - $batch_start;

        return $elapsed < 0 ? 0 : $elapsed;
    }
}
