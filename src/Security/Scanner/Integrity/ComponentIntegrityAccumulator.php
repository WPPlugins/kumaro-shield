<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Integrity;

use Kumaro\Shield\Security\Scanner\Component\ComponentIdentity;
use Kumaro\Shield\Security\Scanner\Component\ComponentProvenance;
use Kumaro\Shield\Security\Scanner\Component\ComponentRoot;
use Kumaro\Shield\Security\Scanner\Filesystem\FilesystemReader;
use Kumaro\Shield\Security\Scanner\Filesystem\ScanRoot;
use Kumaro\Shield\Security\Scanner\Inventory\FileInventoryEntry;
use Kumaro\Shield\Security\Scanner\Reference\ComponentReferenceManifest;

/**
 * Batch-fed per-component integrity session (M5.5 foundation).
 *
 * Consumes bounded M5.3 batch entries against one component
 * manifest for one pinned identity: covered files hash until the
 * per-call byte budget binds (remainder returns as deferred
 * entries for the next call — never partially hashed, never
 * compared), extras classify for free, and duplicates collapse by
 * component identity + relative path + observation type
 * (crash-before-checkpoint replays cannot double-count).
 * Observations stay in memory, bounded by manifest size plus a
 * hard observation cap with honest truncation.
 *
 * Finalization is race-honest: missing files reconcile only when
 * traversal completed AND the component is still present AND its
 * version still matches the pinned identity. A version change
 * (legitimate update or hostile swap — indistinguishable here)
 * yields COMPONENT_CHANGED_DURING_SCAN instead of comparing old
 * bytes against a new release; a vanished component yields
 * COMPONENT_UNAVAILABLE instead of hundreds of false missing
 * files. The caller supplies the re-read version and presence
 * (future orchestration re-asks discovery); this class only
 * compares, never invents.
 */
final class ComponentIntegrityAccumulator
{
    /**
     * Per-consume hashed-byte stop: ~8 MiB keeps one integrity
     * batch CPU/time-bounded on shared hosting (reused M5.4
     * rationale: a large component finishes across a handful of
     * batches). Overshoot is bounded by a single file (which
     * itself is per-file capped).
     */
    public const DEFAULT_MAX_BATCH_BYTES = 8388608;

    /**
     * Stat-first per-file refusal: far above legitimate plugin
     * files, so a hostile multi-gigabyte file costs one stat and
     * an honest FILE_TOO_LARGE — never a comparison.
     */
    public const DEFAULT_MAX_FILE_BYTES = 16777216;

    /**
     * Observation list ceiling: orders above legitimate
     * in-component extras; pathological trees truncate with the
     * coverage flag telling the truth about it.
     */
    public const MAX_OBSERVATIONS = 5000;

    /**
     * @var ComponentIdentity Pinned at session start; the version
     *   reconciliation compares against this.
     */
    private $identity;

    /**
     * @var ComponentReferenceManifest
     */
    private $manifest;

    /**
     * @var string ScanRoot-relative component scope prefix.
     */
    private $component_prefix;

    /**
     * @var ComponentRoot
     */
    private $component_root;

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
     * @var array<string,bool> Emitted observation identities
     *   (component identity + relative path + observation type):
     *   crash-before-checkpoint replays collapse here, so no
     *   observation — terminal or extra — can double-count.
     */
    private $emitted = [];

    /**
     * @var ComponentIntegrityObservation[]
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
    public function __construct(
        ComponentIdentity $identity,
        ComponentReferenceManifest $manifest,
        string $component_prefix,
        ComponentRoot $component_root,
        int $max_batch_bytes = self::DEFAULT_MAX_BATCH_BYTES,
        int $max_file_bytes = self::DEFAULT_MAX_FILE_BYTES
    ) {
        if ($max_batch_bytes < 1 || $max_file_bytes < 1) {
            throw new \InvalidArgumentException('Integrity byte budgets must be positive.');
        }

        if ($component_prefix === '' || strpos($component_prefix, "\0") !== false) {
            throw new \InvalidArgumentException('Component prefix must be non-empty and NUL-free.');
        }

        if (!$manifest->identity()->equals($identity)) {
            throw new \InvalidArgumentException('Manifest identity must match the pinned component identity.');
        }

        $this->identity         = $identity;
        $this->manifest         = $manifest;
        $this->component_prefix = $component_prefix;
        $this->component_root   = $component_root;
        $this->max_batch_bytes  = $max_batch_bytes;
        $this->max_file_bytes   = $max_file_bytes;
    }

    /**
     * Consume one bounded batch of inventory entries.
     *
     * The byte budget is per call (one integrity batch, typically
     * fed by one M5.3 batch): each call starts fresh, so deferred
     * entries re-fed on a later call are evaluated instead of
     * deadlocking against an exhausted cumulative budget.
     * Overshoot past the cap is bounded by a single
     * per-file-capped hash.
     *
     * @param array<array-key,mixed> $entries FileInventoryEntry list.
     * @return array{observations:ComponentIntegrityObservation[], deferred:FileInventoryEntry[], bytes_hashed:int}
     *
     * @throws \InvalidArgumentException On malformed entries (caller bug).
     */
    public function consume(
        array $entries,
        ComponentFileHasher $hasher,
        FilesystemReader $reader,
        ScanRoot $root
    ): array {
        $evaluator    = new ComponentIntegrityEvaluator();
        $observations = [];
        $deferred     = [];
        $call_bytes   = 0;

        foreach ($entries as $entry) {
            if (!$entry instanceof FileInventoryEntry) {
                throw new \InvalidArgumentException('Integrity batches carry inventory entries.');
            }

            $component_relative = ComponentIntegrityEvaluator::component_relative_for(
                $entry->relative(),
                $this->component_prefix,
                $root->flavor()
            );

            if ($component_relative === null || $component_relative === '') {
                continue;
            }

            $dedup = $this->identity->cache_key() . "\0" . $component_relative;

            if (array_key_exists($dedup, $this->seen)) {
                continue;
            }

            unset($this->deferred[$dedup]);

            $covered = $this->manifest->has($component_relative);

            if ($covered && $call_bytes >= $this->max_batch_bytes) {
                $this->deferred[$dedup] = true;
                $deferred[]             = $entry;

                continue;
            }

            $observation = $evaluator->evaluate_entry(
                $entry,
                $this->component_prefix,
                $this->manifest,
                $this->component_root,
                $hasher,
                $reader,
                $root,
                $this->max_file_bytes
            );

            if ($observation === null) {
                continue;
            }

            if ($observation->is_terminal_for_path() && $this->manifest->has($component_relative)) {
                $this->seen[$dedup] = true;
            }

            $observation_key = $dedup . "\0" . $observation->type();

            if (array_key_exists($observation_key, $this->emitted)) {
                // Crash replay of an already-recorded observation:
                // collapse, do not double-count or double-report
                // (bytes still charge both budgets honestly).
                $entry_bytes         = $evaluator->last_bytes_read();
                $call_bytes          += $entry_bytes;
                $this->bytes_hashed  += $entry_bytes;

                continue;
            }

            $this->emitted[$observation_key] = true;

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

    private function record(ComponentIntegrityObservation $observation): void
    {
        if (count($this->observations) >= self::MAX_OBSERVATIONS) {
            $this->truncated = true;

            return;
        }

        $this->observations[] = $observation;
    }

    /**
     * Finalize the component session.
     *
     * @param bool        $traversal_complete Whether the authorized
     *   scope was fully traversed (M5.3 terminal truth).
     * @param bool        $component_present Whether re-resolution
     *   still finds the component installed.
     * @param string|null $current_version Re-read installed version
     *   (null when unreadable — treated as changed: an
     *   unverifiable version cannot extend the old reference).
     */
    public function finalize(bool $traversal_complete, bool $component_present, ?string $current_version): ComponentIntegrityResult
    {
        $provenance = ComponentProvenance::WORDPRESS_ORG;

        if (!$component_present) {
            return ComponentIntegrityResult::component_unavailable($this->identity, $provenance);
        }

        if ($current_version === null || $current_version !== $this->identity->version()) {
            return ComponentIntegrityResult::changed_during_scan($this->identity, $provenance);
        }

        $missing = [];

        if ($traversal_complete) {
            foreach ($this->manifest->paths() as $path) {
                $dedup = $this->identity->cache_key() . "\0" . $path;

                if (!array_key_exists($dedup, $this->seen) && !array_key_exists($dedup, $this->deferred)) {
                    $missing[] = $path;
                }
            }

            foreach ($missing as $path) {
                $digests = $this->manifest->digests_for($path);

                if ($digests === null) {
                    continue;
                }

                $this->record(ComponentIntegrityObservation::create(
                    ComponentIntegrityObservation::EXPECTED_COMPONENT_FILE_MISSING,
                    $path,
                    $this->manifest->prefers_sha256($path)
                        ? ComponentHashResult::ALGORITHM_SHA256
                        : ComponentHashResult::ALGORITHM_MD5,
                    $digests,
                    null,
                    $provenance
                ));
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
            if ($observation->type() === ComponentIntegrityObservation::MATCHED) {
                $matched++;
            } elseif ($observation->type() === ComponentIntegrityObservation::CHECKSUM_MISMATCH) {
                $mismatched++;
            } elseif ($observation->type() === ComponentIntegrityObservation::UNREADABLE_FILE) {
                $unreadable++;
            } elseif ($observation->type() === ComponentIntegrityObservation::UNSTABLE_FILE) {
                $unstable++;
            } elseif ($observation->type() === ComponentIntegrityObservation::FILE_TOO_LARGE) {
                $too_large++;
            } elseif ($observation->type() === ComponentIntegrityObservation::HASH_FAILED) {
                $hash_failed++;
            } elseif ($observation->type() === ComponentIntegrityObservation::UNSAFE_TARGET) {
                $unsafe++;
            } elseif ($observation->type() === ComponentIntegrityObservation::EXPECTED_COMPONENT_FILE_TYPE_CHANGED) {
                $type_changed++;
            } elseif ($observation->type() === ComponentIntegrityObservation::EXTRA_COMPONENT_FILE) {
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

        $integrity = ComponentIntegrityResult::INTEGRITY_MATCHED;

        if ($changed) {
            $integrity = ComponentIntegrityResult::INTEGRITY_CHANGED;
        } elseif ($unsafe > 0 || $type_changed > 0) {
            $integrity = ComponentIntegrityResult::INTEGRITY_UNKNOWN;
        }

        return new ComponentIntegrityResult(
            ComponentIntegrityResult::REFERENCE_AVAILABLE,
            $incomplete ? ComponentIntegrityResult::COVERAGE_INCOMPLETE : ComponentIntegrityResult::COVERAGE_COMPLETE,
            $integrity,
            $this->identity->type(),
            $this->identity->slug(),
            $this->identity->version(),
            $provenance,
            false,
            true,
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
     * @return int Outstanding deferred paths (re-feed to finish).
     */
    public function deferred_count(): int
    {
        return count($this->deferred);
    }
}
