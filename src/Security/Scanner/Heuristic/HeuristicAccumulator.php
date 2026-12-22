<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Heuristic;

use Kumaro\Shield\Security\Scanner\Filesystem\FilesystemReader;
use Kumaro\Shield\Security\Scanner\Filesystem\ScanRoot;
use Kumaro\Shield\Security\Scanner\Inventory\FileInventoryEntry;
use Kumaro\Shield\Security\Scanner\Signature\SignatureContentReader;

/**
 * Batch-fed heuristic session (M5.8 foundation).
 *
 * Consumes bounded inventory batches through one evaluator:
 * files stream whole (windows and stability demand atomic
 * per-file reads), so the per-call content budget binds between
 * files — an entry that would overspend the remaining budget
 * defers to the next call untouched, never half-scanned. The
 * budget always covers at least one max-size file (constructor
 * invariant), so deferral always makes progress. Observations
 * deduplicate by path+heuristic+revision across replays, the
 * retained list caps at 2000 with counts staying total, and
 * finalization separates signal presence from coverage
 * completeness: `signals = true` with `coverage = incomplete`
 * is reported exactly that way.
 */
final class HeuristicAccumulator
{
    /**
     * Per-consume content stop: 8 MiB keeps one heuristic batch
     * inside a shared-hosting request slice while whole-file
     * atomicity keeps measurement exact. Deferred entries
     * re-feed on later calls against a fresh budget.
     */
    public const DEFAULT_MAX_BATCH_BYTES = 8388608;

    /**
     * Retained-observation ceiling: counts continue past it, the
     * list does not, and the flag tells the truth about it.
     */
    public const MAX_OBSERVATIONS = 2000;

    /**
     * @var HeuristicEvaluator
     */
    private $evaluator;

    /**
     * @var SignatureContentReader Shared authorized content port.
     */
    private $content;

    /**
     * @var string Builtin set version pinned for this session.
     */
    private $heuristic_set_version;

    /**
     * @var int
     */
    private $max_batch_bytes;

    /**
     * @var int
     */
    private $max_observations;

    /**
     * @var array<string,bool> Emitted observation identities.
     */
    private $emitted = [];

    /**
     * @var HeuristicObservation[]
     */
    private $observations = [];

    /**
     * @var array<string,int>
     */
    private $counts = [];

    /**
     * @var int
     */
    private $files_examined = 0;

    /**
     * @var int
     */
    private $files_scanned = 0;

    /**
     * @var int
     */
    private $files_skipped = 0;

    /**
     * @var int
     */
    private $bytes_scanned = 0;

    /**
     * @var bool
     */
    private $truncated = false;

    /**
     * @var bool
     */
    private $failed = false;

    /**
     * @var bool Coverage-costing outcome seen (too large,
     *   unreadable, unsafe, unstable, failed file).
     */
    private $incomplete_cost = false;

    /**
     * @var array<string,bool> Deferred entry identities (relative
     *   paths) still owed a scan on a later call.
     */
    private $deferred_paths = [];

    /**
     * @throws \InvalidArgumentException On unusable budgets (caller bug).
     */
    public function __construct(
        HeuristicEvaluator $evaluator,
        SignatureContentReader $content,
        string $heuristic_set_version,
        int $max_batch_bytes = self::DEFAULT_MAX_BATCH_BYTES,
        int $max_observations = self::MAX_OBSERVATIONS
    ) {
        if ($max_batch_bytes < 1) {
            throw new \InvalidArgumentException('Heuristic batch budget must be positive.');
        }

        if ($max_observations < 1) {
            throw new \InvalidArgumentException('Heuristic observation cap must be positive.');
        }

        if ($max_batch_bytes < $evaluator->max_file_bytes()) {
            throw new \InvalidArgumentException('Heuristic batch budget must cover one max-size file.');
        }

        if ($heuristic_set_version === '' || strpos($heuristic_set_version, "\0") !== false) {
            throw new \InvalidArgumentException('Heuristic set version must be non-empty.');
        }

        $this->evaluator             = $evaluator;
        $this->content               = $content;
        $this->heuristic_set_version = $heuristic_set_version;
        $this->max_batch_bytes       = $max_batch_bytes;
        $this->max_observations      = $max_observations;
    }

    /**
     * Consume one bounded batch of inventory entries.
     *
     * @param array<array-key,mixed> $entries FileInventoryEntry list.
     * @return array{outcomes:HeuristicFileResult[], deferred:FileInventoryEntry[], bytes_scanned:int}
     *
     * @throws \InvalidArgumentException On malformed entries (caller bug).
     */
    public function consume(
        array $entries,
        FilesystemReader $reader,
        ScanRoot $root
    ): array {
        $outcomes   = [];
        $deferred   = [];
        $call_bytes = 0;

        foreach ($entries as $entry) {
            if (!$entry instanceof FileInventoryEntry) {
                throw new \InvalidArgumentException('Heuristic batches carry inventory entries.');
            }

            $this->files_examined++;

            if ($call_bytes >= $this->max_batch_bytes) {
                $this->deferred_paths[$entry->relative()] = true;
                $deferred[] = $entry;

                continue;
            }

            unset($this->deferred_paths[$entry->relative()]);

            try {
                $outcome = $this->evaluator->scan_entry($entry, $this->content, $reader, $root);
            } catch (\Throwable $exception) {
                $this->failed = true;

                continue;
            }

            $call_bytes          += $outcome->bytes_scanned();
            $this->bytes_scanned += $outcome->bytes_scanned();
            $outcomes[]            = $outcome;

            if ($outcome->status() === HeuristicFileResult::SKIPPED_NOT_ELIGIBLE
                || $outcome->status() === HeuristicFileResult::SKIPPED_SENSITIVE) {
                $this->files_skipped++;
            } elseif ($outcome->status() === HeuristicFileResult::SCANNED
                || $outcome->status() === HeuristicFileResult::SCANNED_WITH_SIGNALS) {
                $this->files_scanned++;
            }

            if ($outcome->costs_completeness()) {
                $this->incomplete_cost = true;
            }

            if ($outcome->status() === HeuristicFileResult::FAILED) {
                $this->failed = true;
            }

            foreach ($outcome->observations() as $observation) {
                $key = $observation->dedup_key();

                if (isset($this->emitted[$key])) {
                    continue;
                }

                $this->emitted[$key] = true;

                if (!isset($this->counts[$observation->heuristic_id()])) {
                    $this->counts[$observation->heuristic_id()] = 0;
                }

                $this->counts[$observation->heuristic_id()]++;

                if (count($this->observations) >= $this->max_observations) {
                    $this->truncated = true;

                    continue;
                }

                $this->observations[] = $observation;
            }
        }

        return ['outcomes' => $outcomes, 'deferred' => $deferred, 'bytes_scanned' => $this->bytes_scanned];
    }

    /**
     * Finalize the session. Truncation never costs coverage
     * (firings past the cap are counted and flagged);
     * unfinished work does: incomplete traversal, outstanding
     * deferrals, coverage-costing file outcomes, or engine
     * failure.
     */
    public function finalize(bool $traversal_complete): HeuristicResult
    {
        $incomplete = !$traversal_complete
            || $this->deferred_outstanding()
            || $this->incomplete_cost
            || $this->failed;

        return new HeuristicResult(
            $this->observations,
            $this->files_examined,
            $this->files_scanned,
            $this->files_skipped,
            $this->bytes_scanned,
            $this->truncated,
            $incomplete ? HeuristicResult::COVERAGE_INCOMPLETE : HeuristicResult::COVERAGE_COMPLETE,
            $this->failed,
            $this->heuristic_set_version,
            $this->counts
        );
    }

    private function deferred_outstanding(): bool
    {
        return $this->deferred_paths !== [];
    }

    public function bytes_scanned(): int
    {
        return $this->bytes_scanned;
    }
}
