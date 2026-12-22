<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Signature;

/**
 * Bounded signature aggregate (M5.7 foundation).
 *
 * Counts what was examined, scanned, skipped, and matched — plus
 * the bytes actually streamed — without ever declaring the site
 * safe or compromised. Match presence and coverage completeness
 * are independent flags by design (`matches = true` with
 * `coverage = incomplete` is a normal state, not a
 * contradiction). The headline prefers MATCHES_PRESENT over
 * INCOMPLETE for urgency (certain evidence first, M5.4
 * precedent) while the coverage flag preserves the caveat; FAILED
 * headlines over everything. The signature set version travels
 * with the result so every observation stays auditable against
 * the exact pattern set that produced it.
 */
final class SignatureResult
{
    public const COVERAGE_COMPLETE   = 'complete';
    public const COVERAGE_INCOMPLETE = 'incomplete';

    public const STATE_MATCHES_PRESENT              = 'matches_present';
    public const STATE_NO_MATCHES_IN_COMPLETED_SCOPE = 'no_matches_in_completed_scope';
    public const STATE_INCOMPLETE                   = 'incomplete';
    public const STATE_FAILED                       = 'failed';

    /**
     * @var SignatureObservation[]
     */
    private $observations;

    /**
     * @var int
     */
    private $files_examined;

    /**
     * @var int
     */
    private $files_scanned;

    /**
     * @var int
     */
    private $files_skipped;

    /**
     * @var int Content bytes streamed this session.
     */
    private $bytes_scanned;

    /**
     * @var bool
     */
    private $truncated;

    /**
     * @var string COVERAGE_*.
     */
    private $coverage;

    /**
     * @var bool
     */
    private $failed;

    /**
     * @var string Builtin set version (e.g. `m5.7-v1`).
     */
    private $signature_set_version;

    /**
     * @var array<string,int> Signature ID => total firing count.
     */
    private $counts;

    /**
     * @param array<array-key,mixed> $observations
     * @param array<array-key,mixed> $counts
     *
     * @throws \InvalidArgumentException On malformed results.
     */
    public function __construct(
        array $observations,
        int $files_examined,
        int $files_scanned,
        int $files_skipped,
        int $bytes_scanned,
        bool $truncated,
        string $coverage,
        bool $failed,
        string $signature_set_version,
        array $counts
    ) {
        if ($coverage !== self::COVERAGE_COMPLETE && $coverage !== self::COVERAGE_INCOMPLETE) {
            throw new \InvalidArgumentException('Invalid signature coverage.');
        }

        foreach (['files_examined' => $files_examined, 'files_scanned' => $files_scanned, 'files_skipped' => $files_skipped, 'bytes_scanned' => $bytes_scanned] as $name => $value) {
            if ($value < 0) {
                throw new \InvalidArgumentException('Signature counters must be non-negative.');
            }
        }

        if ($signature_set_version === '' || strpos($signature_set_version, "\0") !== false) {
            throw new \InvalidArgumentException('Signature set version must be non-empty.');
        }

        $clean_observations = [];

        foreach ($observations as $observation) {
            if (!$observation instanceof SignatureObservation) {
                throw new \InvalidArgumentException('Signature observations must be signature observations.');
            }

            $clean_observations[] = $observation;
        }

        $clean_counts = [];

        foreach ($counts as $signature_id => $count) {
            if (!is_string($signature_id) || $signature_id === '' || !is_int($count) || $count < 0) {
                throw new \InvalidArgumentException('Signature counts must map IDs to non-negative integers.');
            }

            $clean_counts[$signature_id] = $count;
        }

        $this->observations          = $clean_observations;
        $this->files_examined        = $files_examined;
        $this->files_scanned         = $files_scanned;
        $this->files_skipped         = $files_skipped;
        $this->bytes_scanned         = $bytes_scanned;
        $this->truncated             = $truncated;
        $this->coverage              = $coverage;
        $this->failed                = $failed;
        $this->signature_set_version = $signature_set_version;
        $this->counts                = $clean_counts;
    }

    public function state(): string
    {
        if ($this->failed) {
            return self::STATE_FAILED;
        }

        if ($this->observations !== []) {
            return self::STATE_MATCHES_PRESENT;
        }

        if ($this->coverage === self::COVERAGE_INCOMPLETE) {
            return self::STATE_INCOMPLETE;
        }

        return self::STATE_NO_MATCHES_IN_COMPLETED_SCOPE;
    }

    /**
     * Honest one-line headline for the state (review wording,
     * never a verdict).
     */
    public function summary(): string
    {
        if ($this->failed) {
            return 'Signature scanning could not be completed because the engine failed.';
        }

        if ($this->observations !== []) {
            return 'Deterministic signature matches were detected and should be reviewed.';
        }

        if ($this->coverage === self::COVERAGE_INCOMPLETE) {
            return 'Signature scanning is incomplete; no conclusion can be drawn for the unscanned remainder.';
        }

        return 'No deterministic signature matches were detected in the completed scan scope.';
    }

    public function has_matches(): bool
    {
        return $this->observations !== [];
    }

    /**
     * @return SignatureObservation[]
     */
    public function observations(): array
    {
        return $this->observations;
    }

    public function files_examined(): int
    {
        return $this->files_examined;
    }

    public function files_scanned(): int
    {
        return $this->files_scanned;
    }

    public function files_skipped(): int
    {
        return $this->files_skipped;
    }

    public function bytes_scanned(): int
    {
        return $this->bytes_scanned;
    }

    public function truncated(): bool
    {
        return $this->truncated;
    }

    public function coverage(): string
    {
        return $this->coverage;
    }

    public function failed(): bool
    {
        return $this->failed;
    }

    public function signature_set_version(): string
    {
        return $this->signature_set_version;
    }

    /**
     * @return array<string,int>
     */
    public function counts(): array
    {
        return $this->counts;
    }
}
