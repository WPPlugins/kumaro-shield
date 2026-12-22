<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Inventory;

/**
 * Single batched-traversal outcome (M5.3 foundation).
 *
 * Batch-local evidence for the scan-run control plane: per-batch
 * tallies (deltas, never scan totals), the stop reason, and — only
 * when paused for continuation — the next spine frames. A null stop
 * with null frames means the seeded scope drained completely.
 *
 * Stopped vocabulary: null (drained), `batch_cap` (per-batch budget
 * reached, resumable), `entry_limit` / `directory_limit`
 * (whole-scan safety cap hit, terminal), `callback_failed`
 * (consumer blew up, terminal), `root_lost` (authorized root gone,
 * terminal). Directory-listing failures split into `dir_unreadable`
 * / `dir_disappeared` (untraversed subtrees) versus ordinary
 * per-entry errors, so the runner can tell classified outcomes from
 * lost coverage.
 */
final class CursorBatchOutcome
{
    public const STOP_BATCH_CAP       = 'batch_cap';
    public const STOP_ENTRY_LIMIT     = 'entry_limit';
    public const STOP_DIRECTORY_LIMIT = 'directory_limit';
    public const STOP_CALLBACK_FAILED = 'callback_failed';
    public const STOP_ROOT_LOST       = 'root_lost';

    /**
     * @var string|null
     */
    private $stopped;

    /**
     * @var array<int,array{dir:string,after:string|null}>|null
     */
    private $next_frames;

    /**
     * @var FileInventoryEntry[]
     */
    private $entries;

    /**
     * @var array<string,int>
     */
    private $zone_counts;

    /**
     * @var array<string,int>
     */
    private $tally;

    /**
     * @param array<array-key,mixed>|null $next_frames
     * @param array<array-key,mixed>      $entries FileInventoryEntry list.
     * @param array<array-key,mixed>      $zone_counts Zone => count.
     * @param array<array-key,mixed>      $tally Batch deltas: emitted,
     *   directories, symlinks, unsafe, unreadable, disappeared,
     *   depth_cut, dir_unreadable, dir_disappeared.
     *
     * @throws \InvalidArgumentException On malformed outcome data.
     */
    public function __construct(
        ?string $stopped,
        ?array $next_frames,
        array $entries,
        array $zone_counts,
        array $tally
    ) {
        if ($stopped !== null
            && $stopped !== self::STOP_BATCH_CAP
            && $stopped !== self::STOP_ENTRY_LIMIT
            && $stopped !== self::STOP_DIRECTORY_LIMIT
            && $stopped !== self::STOP_CALLBACK_FAILED
            && $stopped !== self::STOP_ROOT_LOST) {
            throw new \InvalidArgumentException('Invalid batch stop reason.');
        }

        if ($stopped === null && $next_frames !== null) {
            throw new \InvalidArgumentException('A drained batch must not carry continuation frames.');
        }

        if ($stopped === self::STOP_CALLBACK_FAILED && $next_frames !== null) {
            throw new \InvalidArgumentException('A failed batch must not carry continuation frames.');
        }

        if ($stopped === self::STOP_ROOT_LOST && $next_frames !== null) {
            throw new \InvalidArgumentException('A root-lost batch must not carry continuation frames.');
        }

        if ($next_frames !== null) {
            $clean_frames = [];

            foreach ($next_frames as $frame) {
                if (!is_array($frame)
                    || !array_key_exists('dir', $frame)
                    || !array_key_exists('after', $frame)
                    || !is_string($frame['dir'])
                    || ($frame['after'] !== null && !is_string($frame['after']))) {
                    throw new \InvalidArgumentException('Invalid continuation frame.');
                }

                $clean_frames[] = ['dir' => $frame['dir'], 'after' => $frame['after']];
            }

            $next_frames = $clean_frames;
        }

        $clean_entries = [];

        foreach ($entries as $entry) {
            if (!$entry instanceof FileInventoryEntry) {
                throw new \InvalidArgumentException('Batch entries must be file inventory entries.');
            }

            $clean_entries[] = $entry;
        }

        $required    = ['emitted', 'directories', 'symlinks', 'unsafe', 'unreadable', 'disappeared', 'depth_cut', 'dir_unreadable', 'dir_disappeared'];
        $clean_tally = [];

        foreach ($required as $key) {
            if (!array_key_exists($key, $tally)) {
                throw new \InvalidArgumentException('Batch tally must hold non-negative integers.');
            }

            $value = $tally[$key];

            if (!is_int($value) || $value < 0) {
                throw new \InvalidArgumentException('Batch tally must hold non-negative integers.');
            }

            $clean_tally[$key] = $value;
        }

        $clean_zones = [];

        foreach ($zone_counts as $zone => $count) {
            if (!is_string($zone) || !is_int($count) || $count < 0) {
                throw new \InvalidArgumentException('Zone counts must map zones to non-negative integers.');
            }

            $clean_zones[$zone] = $count;
        }

        $this->stopped     = $stopped;
        $this->next_frames = $next_frames === null ? null : $clean_frames;
        $this->entries     = $clean_entries;
        $this->zone_counts = $clean_zones;
        $this->tally       = $clean_tally;
    }

    public function stopped(): ?string
    {
        return $this->stopped;
    }

    public function is_complete(): bool
    {
        return $this->stopped === null;
    }

    /**
     * @return array<int,array{dir:string,after:string|null}>|null
     */
    public function next_frames(): ?array
    {
        return $this->next_frames;
    }

    /**
     * @return FileInventoryEntry[]
     */
    public function entries(): array
    {
        return $this->entries;
    }

    /**
     * @return array<string,int>
     */
    public function zone_counts(): array
    {
        return $this->zone_counts;
    }

    /**
     * @return array<string,int>
     */
    public function tally(): array
    {
        return $this->tally;
    }
}
