<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Integrity;

use Kumaro\Shield\Security\Scanner\Component\ComponentIdentity;

/**
 * Bounded per-component integrity aggregate (M5.5 foundation).
 *
 * Three independent dimensions — never collapsed into one lossy
 * verdict: reference (is there a trustworthy manifest for this
 * exact slug+version?), coverage (was everything required
 * evaluated?), integrity (what did the bytes say?). A fourth
 * concern, the component's own stability across the scan, arrives
 * as explicit race states instead of corrupting the dimensions:
 * a version change or disappearance mid-scan can never surface as
 * hundreds of missing files.
 *
 * Headline state() stays conservative AND urgent: proven byte
 * difference or proven absence always surfaces as
 * CHANGES_DETECTED even alongside incomplete coverage; VERIFIED
 * means every expected reference-covered file compared and
 * matched for the pinned version — and nothing else. Components
 * without a trusted reference headline NO_TRUSTED_REFERENCE with
 * UNKNOWN integrity: not verifiable is not failed, not changed,
 * and never alarming wording.
 */
final class ComponentIntegrityResult
{
    public const REFERENCE_AVAILABLE           = 'available';
    public const REFERENCE_UNAVAILABLE         = 'unavailable';
    public const REFERENCE_NO_TRUSTED_REFERENCE = 'no_trusted_reference';
    public const REFERENCE_INVALID             = 'invalid';

    public const COVERAGE_COMPLETE   = 'complete';
    public const COVERAGE_INCOMPLETE = 'incomplete';

    public const INTEGRITY_MATCHED = 'matched';
    public const INTEGRITY_CHANGED = 'changed';
    public const INTEGRITY_UNKNOWN = 'unknown';

    public const STATE_VERIFIED                    = 'verified';
    public const STATE_CHANGES_DETECTED            = 'changes_detected';
    public const STATE_INCOMPLETE                  = 'incomplete';
    public const STATE_NO_TRUSTED_REFERENCE        = 'no_trusted_reference';
    public const STATE_REFERENCE_UNAVAILABLE       = 'reference_unavailable';
    public const STATE_FAILED                      = 'failed';
    public const STATE_COMPONENT_CHANGED_DURING_SCAN = 'component_changed_during_scan';
    public const STATE_COMPONENT_UNAVAILABLE       = 'component_unavailable';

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
     * @var string Component type snapshot (pinned at evaluation).
     */
    private $component_type;

    /**
     * @var string Component slug snapshot.
     */
    private $component_slug;

    /**
     * @var string Component version snapshot.
     */
    private $component_version;

    /**
     * @var string
     */
    private $provenance;

    /**
     * @var bool
     */
    private $version_changed_during_scan;

    /**
     * @var bool
     */
    private $component_present;

    /**
     * @var array<string,int>
     */
    private $counts;

    /**
     * @var ComponentIntegrityObservation[]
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
     * @param array<array-key,mixed> $missing Component-relative paths.
     *
     * @throws \InvalidArgumentException On malformed results.
     */
    public function __construct(
        string $reference,
        string $coverage,
        string $integrity,
        string $component_type,
        string $component_slug,
        string $component_version,
        string $provenance,
        bool $version_changed_during_scan,
        bool $component_present,
        array $counts,
        array $observations,
        array $missing
    ) {
        if ($reference !== self::REFERENCE_AVAILABLE
            && $reference !== self::REFERENCE_UNAVAILABLE
            && $reference !== self::REFERENCE_NO_TRUSTED_REFERENCE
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
            if (!$observation instanceof ComponentIntegrityObservation) {
                throw new \InvalidArgumentException('Observations must be component integrity observations.');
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

        if (!$version_changed_during_scan && !$component_present && $reference === self::REFERENCE_AVAILABLE && $integrity !== self::INTEGRITY_UNKNOWN) {
            throw new \InvalidArgumentException('Absent components settle no integrity claim.');
        }

        $this->reference                   = $reference;
        $this->coverage                    = $coverage;
        $this->integrity                   = $integrity;
        $this->component_type              = $component_type;
        $this->component_slug              = $component_slug;
        $this->component_version           = $component_version;
        $this->provenance                  = $provenance;
        $this->version_changed_during_scan = $version_changed_during_scan;
        $this->component_present           = $component_present;
        $this->counts                      = $clean_counts;
        $this->observations                = $clean_observations;
        $this->missing                     = $clean_missing;
    }

    /**
     * @return array<string,int>
     */
    private static function zero_counts(): array
    {
        return [
            'manifest_files' => 0, 'examined' => 0, 'matched' => 0,
            'mismatched' => 0, 'missing' => 0, 'unreadable' => 0,
            'unstable' => 0, 'too_large' => 0, 'hash_failed' => 0,
            'unsafe' => 0, 'type_changed' => 0, 'extra' => 0,
        ];
    }

    /**
     * No trusted upstream file reference exists for this component
     * (custom, commercial, theme, mu-plugin, drop-in, unknown
     * slug/version): filesystem work (if any) stands on its own
     * while integrity stays UNKNOWN — never verified, never
     * changed, never failed. No alarm by design. Coverage still
     * reports whether the scope was fully traversed, so a partial
     * walk cannot headline as a completed assessment.
     */
    public static function no_trusted_reference(
        ComponentIdentity $identity,
        string $provenance,
        bool $traversal_complete
    ): self {
        return new self(
            self::REFERENCE_NO_TRUSTED_REFERENCE,
            $traversal_complete ? self::COVERAGE_COMPLETE : self::COVERAGE_INCOMPLETE,
            self::INTEGRITY_UNKNOWN,
            $identity->type(),
            $identity->slug(),
            $identity->version(),
            $provenance,
            false,
            true,
            self::zero_counts(),
            [],
            []
        );
    }

    /**
     * Transient reference failure: honestly unverified, retryable.
     */
    public static function reference_unavailable(ComponentIdentity $identity, string $provenance, bool $traversal_complete): self
    {
        return new self(
            self::REFERENCE_UNAVAILABLE,
            $traversal_complete ? self::COVERAGE_COMPLETE : self::COVERAGE_INCOMPLETE,
            self::INTEGRITY_UNKNOWN,
            $identity->type(),
            $identity->slug(),
            $identity->version(),
            $provenance,
            false,
            true,
            self::zero_counts(),
            [],
            []
        );
    }

    public static function reference_invalid(ComponentIdentity $identity, string $provenance, bool $traversal_complete): self
    {
        return new self(
            self::REFERENCE_INVALID,
            $traversal_complete ? self::COVERAGE_COMPLETE : self::COVERAGE_INCOMPLETE,
            self::INTEGRITY_UNKNOWN,
            $identity->type(),
            $identity->slug(),
            $identity->version(),
            $provenance,
            false,
            true,
            self::zero_counts(),
            [],
            []
        );
    }

    /**
     * The installed version moved under the scan (legitimate
     * update or hostile swap — indistinguishable here): comparing
     * on against the old manifest would be dishonest in both
     * directions, so the component re-verifies after the
     * transition instead. Coverage incomplete by construction.
     */
    public static function changed_during_scan(ComponentIdentity $identity, string $provenance): self
    {
        return new self(
            self::REFERENCE_AVAILABLE,
            self::COVERAGE_INCOMPLETE,
            self::INTEGRITY_UNKNOWN,
            $identity->type(),
            $identity->slug(),
            $identity->version(),
            $provenance,
            true,
            true,
            self::zero_counts(),
            [],
            []
        );
    }

    /**
     * The component vanished mid-scan: unavailable, not hundreds
     * of missing files. Missing-file reconciliation requires a
     * confirmed-present component and never runs here.
     */
    public static function component_unavailable(ComponentIdentity $identity, string $provenance): self
    {
        return new self(
            self::REFERENCE_AVAILABLE,
            self::COVERAGE_INCOMPLETE,
            self::INTEGRITY_UNKNOWN,
            $identity->type(),
            $identity->slug(),
            $identity->version(),
            $provenance,
            false,
            false,
            self::zero_counts(),
            [],
            []
        );
    }

    /**
     * Headline state: race states first (they invalidate any
     * reading of the dimensions), then certain change evidence,
     * then reference truth, then coverage. UNKNOWN integrity can
     * never headline as verified: it fails safe to incomplete.
     */
    public function state(): string
    {
        if (!$this->component_present) {
            return self::STATE_COMPONENT_UNAVAILABLE;
        }

        if ($this->version_changed_during_scan) {
            return self::STATE_COMPONENT_CHANGED_DURING_SCAN;
        }

        if ($this->reference === self::REFERENCE_NO_TRUSTED_REFERENCE) {
            return self::STATE_NO_TRUSTED_REFERENCE;
        }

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
     * Anomaly presence for future triage: paths attributed to a
     * specific manifest entry but never safely compared (unsafe
     * targets, type deviations) plus in-component extras.
     * Informational only — never distorts CHANGED (reserved for
     * proven byte difference or absence), while unsafe/type
     * anomalies always force incomplete coverage too.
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

    public function component_type(): string
    {
        return $this->component_type;
    }

    public function component_slug(): string
    {
        return $this->component_slug;
    }

    public function component_version(): string
    {
        return $this->component_version;
    }

    public function provenance(): string
    {
        return $this->provenance;
    }

    public function version_changed_during_scan(): bool
    {
        return $this->version_changed_during_scan;
    }

    public function component_present(): bool
    {
        return $this->component_present;
    }

    /**
     * @return array<string,int>
     */
    public function counts(): array
    {
        return $this->counts;
    }

    /**
     * @return ComponentIntegrityObservation[]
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
     * Factual counters stay primary; ratios never replace them —
     * and never a "clean" percentage across components.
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
