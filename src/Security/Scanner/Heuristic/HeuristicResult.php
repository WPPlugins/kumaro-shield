<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Heuristic;

/**
 * Bounded heuristic aggregate (M5.8 foundation).
 *
 * Counts what was examined, scanned, skipped, and signaled —
 * plus the bytes actually streamed — without ever declaring the
 * site safe or otherwise. Signal presence and coverage
 * completeness are independent flags by design (`signals = true`
 * with `coverage = incomplete` is a normal state, not a
 * contradiction). The headline prefers SIGNALS_PRESENT over
 * INCOMPLETE for urgency (certain evidence first, M5.4
 * precedent) while the coverage flag preserves the caveat;
 * FAILED headlines over everything. The heuristic set version
 * travels with the result so every observation stays auditable
 * against the exact characteristic set that produced it.
 */
final class HeuristicResult
{
    public const COVERAGE_COMPLETE   = 'complete';
    public const COVERAGE_INCOMPLETE = 'incomplete';

    public const STATE_SIGNALS_PRESENT               = 'signals_present';
    public const STATE_NO_SIGNALS_IN_COMPLETED_SCOPE = 'no_signals_in_completed_scope';
    public const STATE_INCOMPLETE                    = 'incomplete';
    public const STATE_FAILED                        = 'failed';

    /**
     * @var HeuristicObservation[]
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
     * @var string Builtin set version (e.g. `m5.8-v1`).
     */
    private $heuristic_set_version;

    /**
     * @var array<string,int> Heuristic ID => total firing count.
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
        string $heuristic_set_version,
        array $counts
    ) {
        if ($coverage !== self::COVERAGE_COMPLETE && $coverage !== self::COVERAGE_INCOMPLETE) {
            throw new \InvalidArgumentException('Invalid heuristic coverage.');
        }

        foreach (['files_examined' => $files_examined, 'files_scanned' => $files_scanned, 'files_skipped' => $files_skipped, 'bytes_scanned' => $bytes_scanned] as $name => $value) {
            if ($value < 0) {
                throw new \InvalidArgumentException('Heuristic counters must be non-negative.');
            }
        }

        if ($heuristic_set_version === '' || strpos($heuristic_set_version, "\0") !== false) {
            throw new \InvalidArgumentException('Heuristic set version must be non-empty.');
        }

        $clean_observations = [];

        foreach ($observations as $observation) {
            if (!$observation instanceof HeuristicObservation) {
                throw new \InvalidArgumentException('Heuristic observations must be heuristic observations.');
            }

            $clean_observations[] = $observation;
        }

        $clean_counts = [];

        foreach ($counts as $heuristic_id => $count) {
            if (!is_string($heuristic_id) || $heuristic_id === '' || !is_int($count) || $count < 0) {
                throw new \InvalidArgumentException('Heuristic counts must map IDs to non-negative integers.');
            }

            $clean_counts[$heuristic_id] = $count;
        }

        $this->observations          = $clean_observations;
        $this->files_examined        = $files_examined;
        $this->files_scanned         = $files_scanned;
        $this->files_skipped         = $files_skipped;
        $this->bytes_scanned         = $bytes_scanned;
        $this->truncated             = $truncated;
        $this->coverage              = $coverage;
        $this->failed                = $failed;
        $this->heuristic_set_version = $heuristic_set_version;
        $this->counts                = $counts;
    }

    public function state(): string
    {
        if ($this->failed) {
            return self::STATE_FAILED;
        }

        if ($this->observations !== []) {
            return self::STATE_SIGNALS_PRESENT;
        }

        if ($this->coverage === self::COVERAGE_INCOMPLETE) {
            return self::STATE_INCOMPLETE;
        }

        return self::STATE_NO_SIGNALS_IN_COMPLETED_SCOPE;
    }

    /**
     * Honest one-line headline for the state (review wording,
     * never a finding about intent).
     */
    public function summary(): string
    {
        if ($this->failed) {
            return 'Heuristic scanning could not be completed because the engine failed.';
        }

        if ($this->observations !== []) {
            return 'Heuristic indicators were detected and should be reviewed.';
        }

        if ($this->coverage === self::COVERAGE_INCOMPLETE) {
            return 'Heuristic scanning is incomplete; no conclusion can be drawn for the unscanned remainder.';
        }

        return 'No heuristic indicators were detected in the completed scan scope.';
    }

    public function has_signals(): bool
    {
        return $this->observations !== [];
    }

    /**
     * @return HeuristicObservation[]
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

    public function heuristic_set_version(): string
    {
        return $this->heuristic_set_version;
    }

    /**
     * @return array<string,int>
     */
    public function counts(): array
    {
        return $this->counts;
    }
}
