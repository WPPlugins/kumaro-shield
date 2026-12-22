<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Inventory;

use Kumaro\Shield\Security\Scanner\Filesystem\DirectoryListing;
use Kumaro\Shield\Security\Scanner\Filesystem\FilesystemNode;
use Kumaro\Shield\Security\Scanner\Filesystem\FilesystemPath;
use Kumaro\Shield\Security\Scanner\Filesystem\FilesystemReader;
use Kumaro\Shield\Security\Scanner\Filesystem\PathEscapeException;
use Kumaro\Shield\Security\Scanner\Filesystem\PathNormalizer;
use Kumaro\Shield\Security\Scanner\Filesystem\ScanRoot;
use Kumaro\Shield\Security\Scanner\Filesystem\ZoneResolver;

/**
 * Bounded iterative filesystem walker (M5.2 foundation, M5.3 batched).
 *
 * Enumerates the authorized root without recursion (explicit stack,
 * so attacker-controlled depth cannot exhaust the PHP call stack),
 * without following symlinks (REPORT_DO_NOT_TRAVERSE_DEFAULT), and
 * without reading file contents (metadata only).
 *
 * One traversal implementation serves both modes: `walk()` is the
 * frozen M5.2 one-shot (identical observable behavior), and
 * `walk_from_cursor()` resumes a validated relative spine for
 * bounded batches. Both funnel through the shared `drain()` loop,
 * so containment decisions cannot diverge between modes.
 *
 * Safety contract, pinned by tests:
 * - never escapes the root: EVERY node (not only recognized links)
 *   proves its effective filesystem target inside the canonical root
 *   before descent or ordinary emission (M5.2A — junctions, reparse
 *   points and mount-like indirection included);
 * - never traverses a symlink target — links are emitted as symlink
 *   entries with a bounded class and force PARTIAL, because content
 *   behind the link was not inspected;
 * - budget exhaustion yields PARTIAL with a limit reason, never
 *   COMPLETED;
 * - losing the root itself (vanished/unreadable) yields FAILED;
 * - ordinary child races (disappeared, unreadable) become bounded
 *   counters and the walk continues — no filesystem-wide locks;
 * - a throwing consumer callback fails the run loudly (FAILED) and
 *   never continues a hidden inconsistent walk.
 *
 * Entry-point hygiene: the walker accepts only server-composed
 * dependencies (reader, root, resolver, budget) plus validated
 * relative spine frames. There is no request input anywhere in this
 * class; absolutes are built exclusively from the canonical root
 * plus listed basenames.
 */
final class FilesystemWalker
{
    /**
     * Hard cap on spine frames per batch call (depth budgets bound
     * real spines far below this; the cap only stops absurd input).
     */
    public const MAX_SPINE_FRAMES = 65;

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
    private $budget;

    public function __construct(
        FilesystemReader $reader,
        ScanRoot $root,
        ZoneResolver $resolver,
        ScanBudget $budget
    ) {
        $this->reader   = $reader;
        $this->root     = $root;
        $this->resolver = $resolver;
        $this->budget   = $budget;
    }

    /**
     * Walk the authorized root.
     *
     * @param callable|null $emit Optional
     *   `function(FileInventoryEntry $entry): void` consumer. When
     *   given, entries stream to the consumer and are NOT retained
     *   (bounded memory regardless of tree size). When null, entries
     *   are collected on the result (still bounded by the budget).
     */
    public function walk(?callable $emit = null): InventoryResult
    {
        $root_absolute = $this->root->canonical();

        $root_listing = $this->reader->list_names($root_absolute);

        if (!$root_listing->is_ok()) {
            return $this->failed_root($root_listing->status());
        }

        /** @var array<int,mixed> $stack */
        $stack = [];

        foreach (array_reverse($root_listing->names()) as $name) {
            $stack[] = ['absolute' => $this->join($root_absolute, $name), 'relative' => $name, 'depth' => 1];
        }

        $tally       = self::fresh_tally();
        $zone_counts = [];
        $collected   = [];

        $drain = $this->drain($stack, $this->budget, 0, 0, null, null, $emit, $tally, $zone_counts, $collected);

        // Merge directory-listing failures into the M5.2 counters so
        // one-shot observable behavior is unchanged.
        $unreadable  = $tally['unreadable'] + $tally['dir_unreadable'];
        $disappeared = $tally['disappeared'] + $tally['dir_disappeared'];

        if ($drain['stopped'] === 'callback_failed') {
            return $this->callback_failed($tally['emitted'], $tally['directories'], $tally['symlinks'], $tally['unsafe'], $unreadable, $disappeared, $tally['depth_cut'], $zone_counts);
        }

        $partial = null;

        if ($drain['stopped'] === 'entry_limit') {
            $partial = InventoryResult::LIMIT_ENTRY_LIMIT;
        } elseif ($drain['stopped'] === 'directory_limit') {
            $partial = InventoryResult::LIMIT_DIRECTORY_LIMIT;
        } elseif ($drain['hints'] !== []) {
            $first = $drain['hints'][0];

            if ($first === 'symlink') {
                $partial = InventoryResult::LIMIT_SYMLINK_SKIPPED;
            } elseif ($first === 'unsafe') {
                $partial = InventoryResult::LIMIT_UNSAFE_TARGET;
            } else {
                $partial = InventoryResult::LIMIT_DEPTH_LIMIT;
            }
        }

        if ($partial !== null) {
            return new InventoryResult(
                InventoryResult::STATUS_PARTIAL,
                $partial,
                $tally['emitted'],
                $tally['directories'],
                $tally['symlinks'],
                $tally['unsafe'],
                $unreadable,
                $disappeared,
                $tally['depth_cut'],
                $zone_counts,
                $collected
            );
        }

        return new InventoryResult(
            InventoryResult::STATUS_COMPLETED,
            null,
            $tally['emitted'],
            $tally['directories'],
            $tally['symlinks'],
            $tally['unsafe'],
            $unreadable,
            $disappeared,
            $tally['depth_cut'],
            $zone_counts,
            $collected
        );
    }

    /**
     * Resume a validated spine for one bounded batch (M5.3).
     *
     * @param array<int,mixed> $frames Raw spine frames, root-first:
     *   each `['dir' => relative|'', 'after' => basename|null]`.
     *   Re-validated here fail-closed; the Run layer validates first
     *   and converts problems to CURSOR_INVALID without calling.
     * @param ScanBudget $scan_budget Whole-scan safety cap.
     * @param int $base_emitted Scan totals before this batch (the
     *   safety cap applies to totals, the batch cap to this batch).
     * @param int $base_dirs Scan directory total before this batch.
     * @param int $batch_entry_cap Per-batch emission stop.
     * @param int $batch_dir_cap Per-batch directory stop.
     * @param string[] $scope_roots Allowed subtree roots ([''] for a
     *   full scan): pause frames outside them are dropped so zone
     *   cursors never smuggle a root frame back in.
     * @param callable|null $emit Optional streaming consumer.
     *
     * @throws \InvalidArgumentException On malformed frames (caller bug).
     * @throws PathEscapeException On escaping frames (caller bug).
     */
    public function walk_from_cursor(
        array $frames,
        ScanBudget $scan_budget,
        int $base_emitted,
        int $base_dirs,
        int $batch_entry_cap,
        int $batch_dir_cap,
        array $scope_roots,
        ?callable $emit = null
    ): CursorBatchOutcome {
        if ($base_emitted < 0 || $base_dirs < 0 || $batch_entry_cap < 1 || $batch_dir_cap < 1) {
            throw new \InvalidArgumentException('Batch offsets and caps must be valid.');
        }

        $spine  = $this->validate_spine($frames, $scan_budget);
        $expand = $this->expand_spine($spine);

        $tally                    = self::fresh_tally();
        $tally['disappeared']     += $expand['dir_disappeared'];
        $tally['unreadable']      += $expand['dir_unreadable'];
        $tally['unsafe']          += $expand['dir_unsafe'];
        $tally['dir_disappeared'] += $expand['dir_disappeared'];
        $tally['dir_unreadable']  += $expand['dir_unreadable'];

        $zone_counts = [];
        $collected   = [];

        if ($expand['root_lost']) {
            return new CursorBatchOutcome(CursorBatchOutcome::STOP_ROOT_LOST, null, [], [], $tally);
        }

        $drain = $this->drain($expand['stack'], $scan_budget, $base_emitted, $base_dirs, $batch_entry_cap, $batch_dir_cap, $emit, $tally, $zone_counts, $collected);

        if ($drain['stopped'] === 'callback_failed') {
            return new CursorBatchOutcome(CursorBatchOutcome::STOP_CALLBACK_FAILED, null, [], $zone_counts, $tally);
        }

        if ($drain['stopped'] === 'batch_cap' && $drain['next_relative'] !== null) {
            $built = $this->build_next_frames($drain['next_relative'], $scope_roots, $tally);

            if ($built['root_lost']) {
                return new CursorBatchOutcome(CursorBatchOutcome::STOP_ROOT_LOST, null, $collected, $zone_counts, $tally);
            }

            if ($built['frames'] === []) {
                // Scope evaporated exactly at the pause point:
                // nothing remains to continue.
                return new CursorBatchOutcome(null, null, $collected, $zone_counts, $tally);
            }

            return new CursorBatchOutcome(CursorBatchOutcome::STOP_BATCH_CAP, $built['frames'], $collected, $zone_counts, $tally);
        }

        $stop = null;

        if ($drain['stopped'] === 'entry_limit') {
            $stop = CursorBatchOutcome::STOP_ENTRY_LIMIT;
        } elseif ($drain['stopped'] === 'directory_limit') {
            $stop = CursorBatchOutcome::STOP_DIRECTORY_LIMIT;
        }

        return new CursorBatchOutcome($stop, null, $collected, $zone_counts, $tally);
    }

    /**
     * Shared traversal loop for one-shot and batched walks.
     *
     * @param array<int,mixed> $stack Seed frames (absolute/relative/depth).
     * @param ScanBudget $budget Whole-scan safety cap.
     * @param int $base_emitted Scan totals before this drain.
     * @param int $base_dirs Scan directory total before this drain.
     * @param int|null $batch_entry_cap Null in one-shot mode.
     * @param int|null $batch_dir_cap Null in one-shot mode.
     * @param callable|null $emit Optional streaming consumer.
     * @param array<string,int> $tally By-ref batch deltas.
     * @param array<string,int> $zone_counts By-ref batch zone counts.
     * @param FileInventoryEntry[] $collected By-ref batch entries.
     *
     * @return array{stopped:?string, next_relative:?string, hints:string[]}
     *   Stopped: null (stack drained), `batch_cap`, `entry_limit`,
     *   `directory_limit`, `callback_failed`. Hints list first-seen
     *   `symlink` / `unsafe` / `depth` coverage events in walk order.
     */
    private function drain(
        array $stack,
        ScanBudget $budget,
        int $base_emitted,
        int $base_dirs,
        ?int $batch_entry_cap,
        ?int $batch_dir_cap,
        ?callable $emit,
        array &$tally,
        array &$zone_counts,
        array &$collected
    ): array {
        $hints = [];

        while ($stack !== []) {
            $frame = array_pop($stack);

            if (!is_array($frame)) {
                continue;
            }

            $absolute = $frame['absolute'] ?? null;
            $relative = $frame['relative'] ?? null;
            $depth    = $frame['depth'] ?? null;

            if (!is_string($absolute) || !is_string($relative) || !is_int($depth)) {
                continue;
            }

            if ($depth > $budget->max_depth()) {
                $tally['depth_cut']++;

                if (!in_array('depth', $hints, true)) {
                    $hints[] = 'depth';
                }

                continue;
            }

            if ($tally['emitted'] + $base_emitted >= $budget->max_entries()) {
                return ['stopped' => 'entry_limit', 'next_relative' => $relative, 'hints' => $hints];
            }

            if ($batch_entry_cap !== null && $tally['emitted'] >= $batch_entry_cap) {
                return ['stopped' => 'batch_cap', 'next_relative' => $relative, 'hints' => $hints];
            }

            $node = $this->reader->read_node($absolute);

            if (!$node->is_ok()) {
                if ($node->status() === FilesystemNode::STATUS_DISAPPEARED) {
                    $tally['disappeared']++;
                } else {
                    $tally['unreadable']++;
                }

                continue;
            }

            if ($node->is_link()) {
                $entry = $this->symlink_entry($relative, $node);

                if ($entry === null) {
                    $tally['unreadable']++;
                    continue;
                }

                $outcome = $this->publish($entry, $emit, $collected, $zone_counts);

                if ($outcome === false) {
                    return ['stopped' => 'callback_failed', 'next_relative' => null, 'hints' => $hints];
                }

                $tally['emitted']++;
                $tally['symlinks']++;

                if (!in_array('symlink', $hints, true)) {
                    $hints[] = 'symlink';
                }

                continue;
            }

            if (!$this->effective_target_inside($absolute)) {
                $entry = $this->unsafe_entry($relative, $node);

                if ($entry === null) {
                    $tally['unreadable']++;
                    continue;
                }

                $outcome = $this->publish($entry, $emit, $collected, $zone_counts);

                if ($outcome === false) {
                    return ['stopped' => 'callback_failed', 'next_relative' => null, 'hints' => $hints];
                }

                $tally['emitted']++;
                $tally['unsafe']++;

                if (!in_array('unsafe', $hints, true)) {
                    $hints[] = 'unsafe';
                }

                continue;
            }

            if ($node->kind() === FilesystemNode::KIND_DIR) {
                if ($tally['directories'] + $base_dirs >= $budget->max_directories()) {
                    return ['stopped' => 'directory_limit', 'next_relative' => $relative, 'hints' => $hints];
                }

                if ($batch_dir_cap !== null && $tally['directories'] >= $batch_dir_cap) {
                    return ['stopped' => 'batch_cap', 'next_relative' => $relative, 'hints' => $hints];
                }

                $entry = $this->node_entry($relative, $node, FileInventoryEntry::TYPE_DIRECTORY);

                if ($entry === null) {
                    $tally['unreadable']++;
                    continue;
                }

                $outcome = $this->publish($entry, $emit, $collected, $zone_counts);

                if ($outcome === false) {
                    return ['stopped' => 'callback_failed', 'next_relative' => null, 'hints' => $hints];
                }

                $tally['emitted']++;
                $tally['directories']++;

                $listing = $this->reader->list_names($absolute);

                if (!$listing->is_ok()) {
                    if ($listing->status() === DirectoryListing::STATUS_DISAPPEARED) {
                        $tally['disappeared']++;
                        $tally['dir_disappeared']++;
                    } else {
                        $tally['unreadable']++;
                        $tally['dir_unreadable']++;
                    }

                    continue;
                }

                foreach (array_reverse($listing->names()) as $child) {
                    $stack[] = [
                        'absolute' => $this->join($absolute, $child),
                        'relative' => $relative . '/' . $child,
                        'depth'    => $depth + 1,
                    ];
                }

                continue;
            }

            $type  = $node->kind() === FilesystemNode::KIND_FILE
                ? FileInventoryEntry::TYPE_FILE
                : FileInventoryEntry::TYPE_OTHER;
            $entry = $this->node_entry($relative, $node, $type);

            if ($entry === null) {
                $tally['unreadable']++;
                continue;
            }

            $outcome = $this->publish($entry, $emit, $collected, $zone_counts);

            if ($outcome === false) {
                return ['stopped' => 'callback_failed', 'next_relative' => null, 'hints' => $hints];
            }

            $tally['emitted']++;
        }

        return ['stopped' => null, 'next_relative' => null, 'hints' => $hints];
    }

    /**
     * @return array<string,int>
     */
    private static function fresh_tally(): array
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
     * Fail-closed spine validation (defense in depth; the Run layer
     * validates first and never calls with forged frames).
     *
     * @param array<int,mixed> $frames
     * @return array<int,array{dir:string,after:string|null}>
     *
     * @throws \InvalidArgumentException On malformed frames (caller bug).
     * @throws PathEscapeException On escaping frames (caller bug).
     */
    private function validate_spine(array $frames, ScanBudget $budget): array
    {
        if ($frames === [] || count($frames) > self::MAX_SPINE_FRAMES) {
            throw new \InvalidArgumentException('Cursor spine must hold 1-65 frames.');
        }

        if (count($frames) > $budget->max_depth() + 1) {
            throw new \InvalidArgumentException('Cursor spine exceeds the depth budget.');
        }

        $spine          = [];
        $previous_dir   = null;
        $previous_after = null;

        foreach ($frames as $frame) {
            if (!is_array($frame) || !array_key_exists('dir', $frame) || !array_key_exists('after', $frame)) {
                throw new \InvalidArgumentException('Malformed cursor frame.');
            }

            $dir   = $frame['dir'];
            $after = $frame['after'];

            if (!is_string($dir) || ($after !== null && !is_string($after))) {
                throw new \InvalidArgumentException('Malformed cursor frame.');
            }

            if ($after !== null && !$this->is_valid_after($after)) {
                throw new PathEscapeException('Invalid cursor resume position.');
            }

            if ($dir === '') {
                if ($previous_dir !== null) {
                    throw new \InvalidArgumentException('Root frame must lead the spine.');
                }
            } else {
                // Throws PathEscapeException / InvalidArgumentException
                // on traversal, absolute, drive, UNC or NUL input.
                FilesystemPath::from_relative($this->root, $dir);

                if (strlen($dir) > 4096) {
                    throw new \InvalidArgumentException('Cursor directory too long.');
                }

                if ($previous_dir !== null) {
                    $prefix = $previous_dir === '' ? '' : $previous_dir . '/';

                    if (strpos($dir, $prefix) !== 0) {
                        throw new \InvalidArgumentException('Cursor spine is not a chain.');
                    }

                    $rest = substr($dir, strlen($prefix));

                    if ($rest === '' || strpos($rest, '/') !== false) {
                        throw new \InvalidArgumentException('Cursor spine must descend one level at a time.');
                    }

                    // The descended child must not lie strictly before
                    // the parent position: equality is the normal
                    // pause shape (child emitted, interior owned by
                    // the deeper frame). Only a position beyond the
                    // child is structurally impossible — a purely
                    // lexical property, so live deletions cannot break
                    // it, only forgeries.
                    if ($previous_after !== null && strcmp($previous_after, $rest) > 0) {
                        throw new PathEscapeException('Cursor spine child is not pending.');
                    }
                }
            }

            $spine[]        = ['dir' => $dir, 'after' => $after];
            $previous_dir   = $dir;
            $previous_after = $after;
        }

        return $spine;
    }

    private function is_valid_after(string $after): bool
    {
        if ($after === '' || $after === '.' || $after === '..') {
            return false;
        }

        if (strlen($after) > 255 || strpos($after, '/') !== false || strpos($after, "\0") !== false) {
            return false;
        }

        if ($this->root->flavor() === PathNormalizer::FLAVOR_WINDOWS
            && (strpos($after, '\\') !== false || strpos($after, ':') !== false)) {
            return false;
        }

        return true;
    }

    /**
     * Rebuild a LIFO resume stack from a validated spine by relisting
     * each level and keeping names strictly after the recorded
     * position (binary-safe lexical order matches listing order).
     *
     * Every non-root spine directory is ALSO re-proven through the
     * effective-target gate before use: a directory turned
     * junction/symlink between batches must refuse here (unsafe
     * tally, frame and everything below it dropped) rather than
     * serve a listing of outside content. The root itself is covered
     * by the runner probe plus the per-node gate on every descended
     * child, so replacement roots degrade to all-unsafe PARTIAL,
     * never traversal.
     *
     * @param array<int,array{dir:string,after:string|null}> $spine
     * @return array{stack:array<int,mixed>, dir_disappeared:int, dir_unreadable:int, dir_unsafe:int, root_lost:bool}
     */
    private function expand_spine(array $spine): array
    {
        /** @var array<int,mixed> $stack */
        $stack       = [];
        $disappeared = 0;
        $unreadable  = 0;
        $unsafe      = 0;
        $depth       = 0;

        foreach ($spine as $frame) {
            $depth++;

            $listing = $this->list_relative($frame['dir']);

            if ($listing === null) {
                return ['stack' => [], 'dir_disappeared' => 0, 'dir_unreadable' => 0, 'dir_unsafe' => 0, 'root_lost' => true];
            }

            if (!$listing->is_ok()) {
                // Live deletion/permission drift mid-scan: the subtree
                // is moot, so drop this frame and everything below it
                // while ancestors already pushed stay valid.
                if ($listing->status() === DirectoryListing::STATUS_DISAPPEARED) {
                    $disappeared++;
                } else {
                    $unreadable++;
                }

                break;
            }

            if ($frame['dir'] !== '' && !$this->effective_target_inside($this->absolute_of($frame['dir']))) {
                // Listed fine but resolves outside (or not at all):
                // junction-like drift between batches. Never serve
                // this listing; drop the frame and everything below.
                $unsafe++;

                break;
            }

            $after   = $frame['after'];
            $pending = [];

            foreach ($listing->names() as $name) {
                if ($after === null || strcmp($name, $after) > 0) {
                    $pending[] = $name;
                }
            }

            $base   = $this->absolute_of($frame['dir']);
            $prefix = $frame['dir'] === '' ? '' : $frame['dir'] . '/';

            foreach (array_reverse($pending) as $name) {
                $stack[] = [
                    'absolute' => $this->join($base, $name),
                    'relative' => $prefix . $name,
                    // Absolute (root-relative segment count) depth, so
                    // resumed zone subtrees keep one-shot depth semantics.
                    'depth'    => count(explode('/', $prefix . $name)),
                ];
            }
        }

        return ['stack' => $stack, 'dir_disappeared' => $disappeared, 'dir_unreadable' => $unreadable, 'dir_unsafe' => $unsafe, 'root_lost' => false];
    }

    /**
     * List a validated relative directory ('' = the root itself).
     *
     * @return DirectoryListing|null Null only when the ROOT itself
     *   cannot be listed (root loss). Non-root failures return their
     *   error listing for bounded classification.
     */
    private function list_relative(string $dir): ?DirectoryListing
    {
        if ($dir === '') {
            $listing = $this->reader->list_names($this->root->canonical());

            return $listing->is_ok() ? $listing : null;
        }

        return $this->reader->list_names($this->root->resolve_relative($dir)->absolute());
    }

    private function absolute_of(string $dir): string
    {
        if ($dir === '') {
            return $this->root->canonical();
        }

        return $this->root->resolve_relative($dir)->absolute();
    }

    /**
     * Derive pause continuation frames from a stopped-before path.
     *
     * Ancestor frames record the spine child itself as `after`, so a
     * resume never re-emits (or re-descends) an already-emitted spine
     * directory — the deeper frame owns that interior. Only the
     * deepest frame (parent of the unprocessed path) derives `after`
     * as greatest-listed-below, keeping the stopped-before entry
     * pending. Relisting is once per spine level, transient, and
     * bounded by the largest single directory (the same bound
     * traversal itself already pays).
     *
     * Frames outside the scope roots are dropped (zone scans must
     * never smuggle a root frame back in). Live-shrink levels with
     * nothing pending truncate the chain; the surviving prefix stays
     * exact for static trees.
     *
     * @param string[] $scope_roots
     * @param array<string,int> $tally By-ref, absorbs pause-race drops.
     * @return array{frames:?array<int,array{dir:string,after:string|null}>, root_lost:bool}
     */
    private function build_next_frames(string $next_relative, array $scope_roots, array &$tally): array
    {
        // Ancestor/child pairs rooted at '': each pair names a spine
        // directory and the basename below it that stays pending.
        // Segments come from explode(), so children never contain
        // separators by construction.
        $segments = explode('/', $next_relative);
        $total    = count($segments);
        $pairs    = [];
        $prefix   = '';

        for ($i = 0; $i < $total; $i++) {
            $segment = $segments[$i];

            if ($segment === '') {
                return ['frames' => [], 'root_lost' => false];
            }

            $pairs[] = ['dir' => $prefix, 'child' => $segment];

            if ($i < $total - 1) {
                $prefix = $prefix === '' ? $segment : $prefix . '/' . $segment;
            }
        }

        $frames = [];
        $count  = count($pairs);

        for ($i = 0; $i < $count; $i++) {
            $dir   = $pairs[$i]['dir'];
            $child = $pairs[$i]['child'];

            if (!$this->frame_in_scope($dir, $scope_roots)) {
                continue;
            }

            $listing = $this->list_relative($dir);

            if ($listing === null) {
                return ['frames' => null, 'root_lost' => true];
            }

            if (!$listing->is_ok()) {
                if ($listing->status() === DirectoryListing::STATUS_DISAPPEARED) {
                    $tally['disappeared']++;
                    $tally['dir_disappeared']++;
                } else {
                    $tally['unreadable']++;
                    $tally['dir_unreadable']++;
                }

                break;
            }

            if ($i + 1 < $count) {
                // Interior spine child: already emitted and owned by
                // the deeper frame — mark completed so resume neither
                // re-emits it nor re-descends outside the deeper frame.
                // Interior frames are always kept: they are chain
                // continuity, not resume positions.
                $frames[] = ['dir' => $dir, 'after' => $child];

                continue;
            }

            $after = null;

            foreach ($listing->names() as $name) {
                if (strcmp($name, $child) < 0 && ($after === null || strcmp($name, $after) > 0)) {
                    $after = $name;
                }
            }

            $has_pending = false;

            foreach ($listing->names() as $name) {
                if ($after === null || strcmp($name, $after) > 0) {
                    $has_pending = true;
                    break;
                }
            }

            if (!$has_pending) {
                break;
            }

            $frames[] = ['dir' => $dir, 'after' => $after];
        }

        return ['frames' => $frames, 'root_lost' => false];
    }

    /**
     * @param string[] $scope_roots
     */
    private function frame_in_scope(string $dir, array $scope_roots): bool
    {
        foreach ($scope_roots as $seed) {
            if ($seed === '') {
                return true;
            }

            if ($dir === $seed || strpos($dir, $seed . '/') === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * Join one child basename onto an absolute directory path.
     *
     * Basenames from directory listings cannot contain `/` or NUL
     * (the filesystem forbids both), so joining is exact — no
     * normalization that could mask a traversal.
     */
    private function join(string $absolute_directory, string $child): string
    {
        return $absolute_directory . '/' . $child;
    }

    /**
     * Build a symlink inventory entry with a bounded link class.
     *
     * The target is classified (internal/external/broken/
     * indeterminate) via the canonical real target and is NEVER
     * traversed. Returns null when even the entry cannot be safely
     * identified (caller counts it unreadable).
     */
    private function symlink_entry(string $relative, FilesystemNode $node): ?FileInventoryEntry
    {
        try {
            $path = FilesystemPath::from_relative($this->root, $relative);
        } catch (PathEscapeException $exception) {
            return null;
        } catch (\InvalidArgumentException $exception) {
            return null;
        }

        $absolute = $path->absolute();
        $target   = $this->reader->read_link_target($absolute);

        if ($target === null) {
            $class = FileInventoryEntry::LINK_INDETERMINATE;
        } else {
            $class = $this->classify_link_target($absolute, $target);
        }

        try {
            return FileInventoryEntry::create(
                $path->relative(),
                $this->resolver->resolve($path->relative()),
                FileInventoryEntry::TYPE_SYMLINK,
                null,
                null,
                FileInventoryEntry::extension_for($this->basename_of($relative)),
                true,
                $node->is_readable(),
                $class
            );
        } catch (\InvalidArgumentException $exception) {
            return null;
        }
    }

    /**
     * Classify a raw link target without following it.
     */
    private function classify_link_target(string $link_absolute, string $raw_target): string
    {
        $flavor = $this->root->flavor();

        if (PathNormalizer::is_absolute($raw_target, $flavor)) {
            $candidate = PathNormalizer::normalize_absolute($raw_target, $flavor);
        } else {
            $parent    = $this->parent_of($link_absolute);
            $candidate = PathNormalizer::normalize_absolute($parent . '/' . $raw_target, $flavor);
        }

        $canonical = $this->reader->canonicalize($candidate);

        if ($canonical === null) {
            // Unresolvable: either the target is missing (broken) or
            // it exists behind a loop/permission wall. Distinguish
            // cheaply without touching target contents.
            $probe = $this->reader->read_node($candidate);

            if ($probe->status() === FilesystemNode::STATUS_DISAPPEARED) {
                return FileInventoryEntry::LINK_BROKEN;
            }

            return FileInventoryEntry::LINK_INDETERMINATE;
        }

        $normalized_canonical = $this->normalize_canonical($canonical);

        if ($normalized_canonical === null) {
            return FileInventoryEntry::LINK_INDETERMINATE;
        }

        if ($this->root->contains_absolute($normalized_canonical)) {
            return FileInventoryEntry::LINK_INTERNAL;
        }

        return FileInventoryEntry::LINK_EXTERNAL;
    }

    /**
     * Normalize a reader-supplied canonical path into root-flavor
     * form for the containment check.
     */
    private function normalize_canonical(string $canonical): ?string
    {
        $flavor = $this->root->flavor();

        if (strpos($canonical, "\0") !== false) {
            return null;
        }

        $unified = $flavor === PathNormalizer::FLAVOR_WINDOWS
            ? str_replace('\\', '/', $canonical)
            : $canonical;

        if (!PathNormalizer::is_absolute($unified, $flavor)) {
            return null;
        }

        return PathNormalizer::normalize_absolute($unified, $flavor);
    }

    /**
     * Per-node effective-target proof, consulted immediately before
     * any descent or ordinary emission decision.
     *
     * Residual TOCTOU note: the target is resolved here, a few calls
     * before listing/descent. A hostile rename in that window cannot
     * be prevented without OS-level handles; M5.2 is detection-only,
     * so the residual is documented rather than locked.
     */
    private function effective_target_inside(string $absolute): bool
    {
        return $this->root->contains_effective_target($this->reader->canonicalize($absolute));
    }

    /**
     * Bounded unsafe-target record: the in-root alias survives with
     * its zone, but kind collapses to OTHER (never traversable,
     * never an ordinary file/dir) and target metadata stays null so
     * no outside fact leaks. Returns null when even the alias is
     * unusable (caller counts it unreadable).
     */
    private function unsafe_entry(string $relative, FilesystemNode $node): ?FileInventoryEntry
    {
        try {
            $path = FilesystemPath::from_relative($this->root, $relative);
        } catch (PathEscapeException $exception) {
            return null;
        } catch (\InvalidArgumentException $exception) {
            return null;
        }

        try {
            return FileInventoryEntry::create(
                $path->relative(),
                $this->resolver->resolve($path->relative()),
                FileInventoryEntry::TYPE_OTHER,
                null,
                null,
                FileInventoryEntry::extension_for($this->basename_of($relative)),
                false,
                $node->is_readable(),
                null
            );
        } catch (\InvalidArgumentException $exception) {
            return null;
        }
    }

    private function parent_of(string $absolute): string
    {
        $position = strrpos($absolute, '/');

        if ($position === false || $position === 0) {
            return '/';
        }

        return substr($absolute, 0, $position);
    }

    private function basename_of(string $relative): string
    {
        $position = strrpos($relative, '/');

        if ($position === false) {
            return $relative;
        }

        $base = substr($relative, $position + 1);

        return $base;
    }

    private function node_entry(string $relative, FilesystemNode $node, string $type): ?FileInventoryEntry
    {
        try {
            $path = FilesystemPath::from_relative($this->root, $relative);
        } catch (PathEscapeException $exception) {
            return null;
        } catch (\InvalidArgumentException $exception) {
            return null;
        }

        try {
            return FileInventoryEntry::create(
                $path->relative(),
                $this->resolver->resolve($path->relative()),
                $type,
                $type === FileInventoryEntry::TYPE_FILE ? $node->size() : null,
                $node->mtime(),
                FileInventoryEntry::extension_for($this->basename_of($relative)),
                false,
                $node->is_readable(),
                null
            );
        } catch (\InvalidArgumentException $exception) {
            return null;
        }
    }

    /**
     * Deliver one entry to the consumer or the collection.
     *
     * @param FileInventoryEntry[] $collected
     * @param array<string,int>    $zone_counts
     */
    private function publish(
        FileInventoryEntry $entry,
        ?callable $emit,
        array &$collected,
        array &$zone_counts
    ): bool {
        $zone = $entry->zone();

        if (!isset($zone_counts[$zone])) {
            $zone_counts[$zone] = 0;
        }

        $zone_counts[$zone]++;

        if ($emit !== null) {
            try {
                $emit($entry);
            } catch (\Throwable $throwable) {
                return false;
            }

            return true;
        }

        $collected[] = $entry;

        return true;
    }

    private function failed_root(string $listing_status): InventoryResult
    {
        if ($listing_status === DirectoryListing::STATUS_DISAPPEARED) {
            $reason = InventoryResult::LIMIT_ROOT_DISAPPEARED;
        } else {
            $reason = InventoryResult::LIMIT_ROOT_UNREADABLE;
        }

        return new InventoryResult(
            InventoryResult::STATUS_FAILED,
            $reason,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            [],
            []
        );
    }

    /**
     * @param array<string,int> $zone_counts
     */
    private function callback_failed(
        int $emitted,
        int $directories,
        int $symlinks,
        int $unsafe,
        int $unreadable,
        int $disappeared,
        int $depth_cut,
        array $zone_counts
    ): InventoryResult {
        return new InventoryResult(
            InventoryResult::STATUS_FAILED,
            InventoryResult::LIMIT_CALLBACK_FAILED,
            $emitted,
            $directories,
            $symlinks,
            $unsafe,
            $unreadable,
            $disappeared,
            $depth_cut,
            $zone_counts,
            []
        );
    }
}
