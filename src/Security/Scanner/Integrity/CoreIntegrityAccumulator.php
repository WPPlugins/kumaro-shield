<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Integrity;

use Kumaro\Shield\Security\Scanner\Filesystem\FilesystemReader;
use Kumaro\Shield\Security\Scanner\Filesystem\ScanRoot;
use Kumaro\Shield\Security\Scanner\Inventory\FileInventoryEntry;
use Kumaro\Shield\Security\Scanner\Reference\CoreChecksumManifest;

/**
 * Batch-fed core integrity session (M5.4 foundation).
 *
 * Consumes bounded M5.3 batch entries against one manifest: covered
 * files hash until the per-call byte budget binds (remainder returns
 * as deferred entries for the next call — never partially hashed,
 * never compared), extras classify for free, and duplicates collapse
 * by relative path (crash-before-checkpoint replays cannot
 * double-count). Observations stay in memory, bounded by manifest
 * size plus a hard observation cap with honest truncation; the
 * seen-set (bounded the same way) drives end-of-scan missing-file
 * reconciliation only when traversal actually completed.
 */
final class CoreIntegrityAccumulator
{
    /**
     * Per-consume hashed-byte stop: ~8 MiB keeps one integrity batch
     * CPU/time-bounded on shared hosting while a ~50 MiB core tree
     * finishes in a handful of batches. Overshoot is bounded by a
     * single file (which itself is per-file capped).
     */
    public const DEFAULT_MAX_BATCH_BYTES = 8388608;

    /**
     * Stat-first per-file refusal: far above legitimate core files
     * (~2 MiB largest stock), so a hostile multi-gigabyte file costs
     * one stat and an honest FILE_TOO_LARGE — never a comparison.
     */
    public const DEFAULT_MAX_FILE_BYTES = 16777216;

    /**
     * Observation list ceiling: orders above legitimate managed-area
     * extras; pathological trees truncate with the coverage flag
     * telling the truth about it.
     */
    public const MAX_OBSERVATIONS = 5000;

    /**
     * @var CoreChecksumManifest
     */
    private $manifest;

    /**
     * @var int
     */
    private $max_batch_bytes;

    /**
     * @var int
     */
    private $max_file_bytes;

    /**
     * @var array<string,bool> Manifest paths with terminal observations.
     */
    private $seen = [];

    /**
     * @var array<string,bool> Covered paths deferred by byte budget,
     *   still owed evaluation.
     */
    private $deferred = [];

    /**
     * @var CoreIntegrityObservation[]
     */
    private $observations = [];

    /**
     * @var bool
     */
    private $truncated = false;

    /**
     * @var int
     */
    private $bytes_hashed = 0;

    /**
     * @throws \InvalidArgumentException On non-positive budgets (caller bug).
     */
    public function __construct(CoreChecksumManifest $manifest, int $max_batch_bytes = self::DEFAULT_MAX_BATCH_BYTES, int $max_file_bytes = self::DEFAULT_MAX_FILE_BYTES)
    {
        if ($max_batch_bytes < 1 || $max_file_bytes < 1) {
            throw new \InvalidArgumentException('Integrity byte budgets must be positive.');
        }

        $this->manifest        = $manifest;
        $this->max_batch_bytes = $max_batch_bytes;
        $this->max_file_bytes  = $max_file_bytes;
    }

    /**
     * Consume one bounded batch of inventory entries.
     *
     * The byte budget is per call (one integrity batch, typically
     * fed by one M5.3 batch): each call starts fresh, so deferred
     * entries re-fed on a later call are evaluated instead of
     * deadlocking against an exhausted cumulative budget. Overshoot
     * past the cap is bounded by a single per-file-capped hash.
     *
     * @param array<array-key,mixed> $entries FileInventoryEntry list.
     * @return array{observations:CoreIntegrityObservation[], deferred:FileInventoryEntry[], bytes_hashed:int}
     *
     * @throws \InvalidArgumentException On malformed entries (caller bug).
     */
    public function consume(
        array $entries,
        FileHasher $hasher,
        FilesystemReader $reader,
        ScanRoot $root
    ): array {
        $evaluator    = new CoreIntegrityEvaluator();
        $observations = [];
        $deferred     = [];
        $call_bytes   = 0;

        foreach ($entries as $entry) {
            if (!$entry instanceof FileInventoryEntry) {
                throw new \InvalidArgumentException('Integrity batches carry inventory entries.');
            }

            $relative = $entry->relative();

            if (array_key_exists($relative, $this->seen)) {
                continue;
            }

            unset($this->deferred[$relative]);

            $covered = $this->manifest->has($relative);

            if ($covered && $call_bytes >= $this->max_batch_bytes) {
                $this->deferred[$relative] = true;
                $deferred[]                = $entry;

                continue;
            }

            $observation = $evaluator->evaluate_entry(
                $entry,
                $this->manifest,
                $hasher,
                $reader,
                $root,
                $this->max_file_bytes
            );

            if ($observation === null) {
                continue;
            }

            if ($observation->is_terminal_for_path() && $this->manifest->has($relative)) {
                $this->seen[$relative] = true;
            }

            // Exact streamed bytes for this entry (extras and skips
            // charge zero); single-file overshoot past the batch cap
            // is bounded by the per-file cap.
            $entry_bytes         = $evaluator->last_bytes_read();
            $call_bytes          += $entry_bytes;
            $this->bytes_hashed  += $entry_bytes;

            $this->record($observation);
            $observations[] = $observation;
        }

        return ['observations' => $observations, 'deferred' => $deferred, 'bytes_hashed' => $this->bytes_hashed];
    }

    private function record(CoreIntegrityObservation $observation): void
    {
        if (count($this->observations) >= self::MAX_OBSERVATIONS) {
            $this->truncated = true;

            return;
        }

        $this->observations[] = $observation;
    }

    /**
     * Missing = manifest paths with no terminal observation and no
     * outstanding deferral — only when traversal actually completed;
     * otherwise the unseen are unevaluated, never missing.
     */
    public function finalize(bool $traversal_complete): CoreIntegrityResult
    {
        $missing = [];

        if ($traversal_complete) {
            foreach ($this->manifest->paths() as $path) {
                if (!array_key_exists($path, $this->seen) && !array_key_exists($path, $this->deferred)) {
                    $missing[] = $path;
                }
            }

            foreach ($missing as $path) {
                $this->record(
                    CoreIntegrityObservation::create(
                        CoreIntegrityObservation::EXPECTED_FILE_MISSING,
                        $path,
                        $this->manifest->checksum_for($path),
                        null,
                        $this->manifest->provenance()
                    )
                );
            }
        }

        $matched      = 0;
        $mismatched   = 0;
        $unreadable   = 0;
        $unstable     = 0;
        $too_large    = 0;
        $hash_failed  = 0;
        $unsafe       = 0;
        $type_changed = 0;
        $extra        = 0;

        foreach ($this->observations as $observation) {
            if ($observation->type() === CoreIntegrityObservation::MATCHED) {
                $matched++;
            } elseif ($observation->type() === CoreIntegrityObservation::CHECKSUM_MISMATCH) {
                $mismatched++;
            } elseif ($observation->type() === CoreIntegrityObservation::UNREADABLE_FILE) {
                $unreadable++;
            } elseif ($observation->type() === CoreIntegrityObservation::UNSTABLE_FILE) {
                $unstable++;
            } elseif ($observation->type() === CoreIntegrityObservation::FILE_TOO_LARGE) {
                $too_large++;
            } elseif ($observation->type() === CoreIntegrityObservation::HASH_FAILED) {
                $hash_failed++;
            } elseif ($observation->type() === CoreIntegrityObservation::UNSAFE_TARGET) {
                $unsafe++;
            } elseif ($observation->type() === CoreIntegrityObservation::EXPECTED_FILE_TYPE_CHANGED) {
                $type_changed++;
            } elseif ($observation->type() === CoreIntegrityObservation::EXTRA_IN_CORE_MANAGED_AREA) {
                $extra++;
            }
        }

        // Anomalous unevaluated paths (unsafe targets, type
        // deviations) always cost completeness: the bytes were never
        // safely comparable. Extras are fully classified and cost
        // nothing — they surface through the anomaly flag instead.
        $incomplete = !$traversal_complete
            || $this->deferred !== []
            || $this->truncated
            || $unreadable > 0
            || $unstable > 0
            || $too_large > 0
            || $hash_failed > 0
            || $unsafe > 0
            || $type_changed > 0;

        // CHANGED stays reserved for proven byte difference or proven
        // absence (missing files need no digest: absence IS the
        // complete observation). Anomalies deliberately do not set
        // it — see anomaly_present().
        $changed = $mismatched > 0 || count($missing) > 0;

        $integrity = CoreIntegrityResult::INTEGRITY_MATCHED;

        if ($changed) {
            $integrity = CoreIntegrityResult::INTEGRITY_CHANGED;
        } elseif ($unsafe > 0 || $type_changed > 0) {
            $integrity = CoreIntegrityResult::INTEGRITY_UNKNOWN;
        }

        return new CoreIntegrityResult(
            CoreIntegrityResult::REFERENCE_AVAILABLE,
            $incomplete ? CoreIntegrityResult::COVERAGE_INCOMPLETE : CoreIntegrityResult::COVERAGE_COMPLETE,
            $integrity,
            [
                'manifest_files' => $this->manifest->count(),
                'examined'       => $matched + $mismatched + $unreadable + $unstable + $too_large + $hash_failed + $unsafe + $type_changed,
                'matched'        => $matched,
                'mismatched'     => $mismatched,
                'missing'        => count($missing),
                'unreadable'     => $unreadable,
                'unstable'       => $unstable,
                'too_large'      => $too_large,
                'hash_failed'    => $hash_failed,
                'unsafe'         => $unsafe,
                'type_changed'   => $type_changed,
                'extra'          => $extra,
            ],
            $this->observations,
            $missing
        );
    }

    public function bytes_hashed(): int
    {
        return $this->bytes_hashed;
    }

    /**
     * @return string[]
     */
    public function deferred_paths(): array
    {
        return array_keys($this->deferred);
    }
}
