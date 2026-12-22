<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Integrity;

/**
 * Bounded core integrity aggregate (M5.4 foundation).
 *
 * Three independent dimensions — never collapsed into one lossy
 * enum: reference (do we have a trustworthy manifest?),
 * coverage (did we evaluate everything required?), integrity
 * (what did the bytes say?). The headline state() stays
 * conservative AND urgent: certain mismatch evidence always
 * surfaces as CHANGES_DETECTED even alongside incomplete coverage
 * (the flags preserve both dimensions); VERIFIED means every
 * expected reference-covered file compared and matched — and
 * nothing else. It never means "no malware exists".
 */
final class CoreIntegrityResult
{
    public const REFERENCE_AVAILABLE   = 'available';
    public const REFERENCE_UNAVAILABLE = 'unavailable';
    public const REFERENCE_INVALID     = 'invalid';

    public const COVERAGE_COMPLETE   = 'complete';
    public const COVERAGE_INCOMPLETE = 'incomplete';

    public const INTEGRITY_MATCHED = 'matched';
    public const INTEGRITY_CHANGED = 'changed';
    public const INTEGRITY_UNKNOWN = 'unknown';

    public const STATE_VERIFIED              = 'verified';
    public const STATE_CHANGES_DETECTED      = 'changes_detected';
    public const STATE_INCOMPLETE            = 'incomplete';
    public const STATE_REFERENCE_UNAVAILABLE = 'reference_unavailable';
    public const STATE_FAILED                = 'failed';

    /**
     * @var string
     */
    private $reference;

    /**
     * @var string
     */
    private $coverage;

    /**
     * @var string
     */
    private $integrity;

    /**
     * @var array<string,int>
     */
    private $counts;

    /**
     * @var CoreIntegrityObservation[]
     */
    private $observations;

    /**
     * @var string[]
     */
    private $missing;

    /**
     * @param array<array-key,mixed> $counts manifest_files, examined,
     *   matched, mismatched, missing, unreadable, unstable, too_large,
     *   hash_failed, unsafe, type_changed, extra.
     * @param array<array-key,mixed> $observations
     * @param array<array-key,mixed> $missing Relative paths.
     *
     * @throws \InvalidArgumentException On malformed results.
     */
    public function __construct(
        string $reference,
        string $coverage,
        string $integrity,
        array $counts,
        array $observations,
        array $missing
    ) {
        if ($reference !== self::REFERENCE_AVAILABLE
            && $reference !== self::REFERENCE_UNAVAILABLE
            && $reference !== self::REFERENCE_INVALID) {
            throw new \InvalidArgumentException('Invalid reference dimension.');
        }

        if ($coverage !== self::COVERAGE_COMPLETE && $coverage !== self::COVERAGE_INCOMPLETE) {
            throw new \InvalidArgumentException('Invalid coverage dimension.');
        }

        if ($integrity !== self::INTEGRITY_MATCHED
            && $integrity !== self::INTEGRITY_CHANGED
            && $integrity !== self::INTEGRITY_UNKNOWN) {
            throw new \InvalidArgumentException('Invalid integrity dimension.');
        }

        $keys         = ['manifest_files', 'examined', 'matched', 'mismatched', 'missing', 'unreadable', 'unstable', 'too_large', 'hash_failed', 'unsafe', 'type_changed', 'extra'];
        $clean_counts = [];

        foreach ($keys as $key) {
            if (!array_key_exists($key, $counts)) {
                throw new \InvalidArgumentException('Integrity counts incomplete.');
            }

            $value = $counts[$key];

            if (!is_int($value) || $value < 0) {
                throw new \InvalidArgumentException('Integrity counts must be non-negative integers.');
            }

            $clean_counts[$key] = $value;
        }

        $clean_observations = [];

        foreach ($observations as $observation) {
            if (!$observation instanceof CoreIntegrityObservation) {
                throw new \InvalidArgumentException('Observations must be integrity observations.');
            }

            $clean_observations[] = $observation;
        }

        $clean_missing = [];

        foreach ($missing as $path) {
            if (!is_string($path) || $path === '' || strpos($path, "\0") !== false) {
                throw new \InvalidArgumentException('Missing paths must be non-empty NUL-free strings.');
            }

            $clean_missing[] = $path;
        }

        if ($reference !== self::REFERENCE_AVAILABLE && $integrity !== self::INTEGRITY_UNKNOWN) {
            throw new \InvalidArgumentException('Without a reference, integrity is unknown.');
        }

        $this->reference    = $reference;
        $this->coverage     = $coverage;
        $this->integrity    = $integrity;
        $this->counts       = $clean_counts;
        $this->observations = $clean_observations;
        $this->missing      = $clean_missing;
    }

    /**
     * No manifest: filesystem work (if any) stands on its own while
     * integrity stays UNKNOWN — never verified, never compromised.
     */
    public static function reference_unavailable(bool $traversal_complete): self
    {
        return new self(
            self::REFERENCE_UNAVAILABLE,
            $traversal_complete ? self::COVERAGE_COMPLETE : self::COVERAGE_INCOMPLETE,
            self::INTEGRITY_UNKNOWN,
            [
                'manifest_files' => 0, 'examined' => 0, 'matched' => 0,
                'mismatched' => 0, 'missing' => 0, 'unreadable' => 0,
                'unstable' => 0, 'too_large' => 0, 'hash_failed' => 0,
                'unsafe' => 0, 'type_changed' => 0, 'extra' => 0,
            ],
            [],
            []
        );
    }

    public static function reference_invalid(bool $traversal_complete): self
    {
        return new self(
            self::REFERENCE_INVALID,
            $traversal_complete ? self::COVERAGE_COMPLETE : self::COVERAGE_INCOMPLETE,
            self::INTEGRITY_UNKNOWN,
            [
                'manifest_files' => 0, 'examined' => 0, 'matched' => 0,
                'mismatched' => 0, 'missing' => 0, 'unreadable' => 0,
                'unstable' => 0, 'too_large' => 0, 'hash_failed' => 0,
                'unsafe' => 0, 'type_changed' => 0, 'extra' => 0,
            ],
            [],
            []
        );
    }

    /**
     * Headline state: certain change evidence (mismatch or missing)
     * always wins over incompleteness — urgency is never hidden
     * behind a coverage caveat, while the flags preserve both facts.
     * UNKNOWN integrity (anomalous paths no digest could settle) can
     * never headline as verified: it fails safe to incomplete.
     */
    public function state(): string
    {
        if ($this->reference === self::REFERENCE_UNAVAILABLE) {
            return self::STATE_REFERENCE_UNAVAILABLE;
        }

        if ($this->reference === self::REFERENCE_INVALID) {
            return self::STATE_FAILED;
        }

        if ($this->integrity === self::INTEGRITY_CHANGED) {
            return self::STATE_CHANGES_DETECTED;
        }

        if ($this->integrity === self::INTEGRITY_UNKNOWN) {
            return self::STATE_INCOMPLETE;
        }

        if ($this->coverage === self::COVERAGE_INCOMPLETE) {
            return self::STATE_INCOMPLETE;
        }

        return self::STATE_VERIFIED;
    }

    /**
     * Security-anomaly presence for future triage: paths the scanner
     * could attribute to a specific manifest entry but never safely
     * compare (unsafe targets, type deviations) plus managed-area
     * extras. Informational only — it never distorts CHANGED (which
     * stays reserved for proven byte difference or absence), while
     * unsafe/type anomalies always force incomplete coverage too.
     */
    public function anomaly_present(): bool
    {
        return $this->counts['unsafe'] > 0
            || $this->counts['type_changed'] > 0
            || $this->counts['extra'] > 0;
    }

    public function reference(): string
    {
        return $this->reference;
    }

    public function coverage(): string
    {
        return $this->coverage;
    }

    public function integrity(): string
    {
        return $this->integrity;
    }

    /**
     * @return array<string,int>
     */
    public function counts(): array
    {
        return $this->counts;
    }

    /**
     * @return CoreIntegrityObservation[]
     */
    public function observations(): array
    {
        return $this->observations;
    }

    /**
     * @return string[]
     */
    public function missing(): array
    {
        return $this->missing;
    }

    /**
     * Verified-reference coverage ratio, or null when the quotient
     * would mislead (no manifest, no files, or unknown integrity).
     * Factual counters stay primary; ratios never replace them.
     */
    public function verified_ratio(): ?float
    {
        if ($this->reference !== self::REFERENCE_AVAILABLE) {
            return null;
        }

        $manifest = $this->counts['manifest_files'];

        if ($manifest < 1) {
            return null;
        }

        return $this->counts['matched'] / $manifest;
    }
}
