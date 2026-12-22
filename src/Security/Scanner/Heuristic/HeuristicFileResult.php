<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Heuristic;

/**
 * Single-file heuristic scan outcome (M5.8 foundation).
 *
 * Terminal per-file truth: what happened to this exact file in
 * this exact session. Files with signals headline
 * SCANNED_WITH_SIGNALS (observations attached); cleanly scanned
 * files SCANNED. Every other status explains why no heuristic
 * claim exists for the file — skipped (ineligible or
 * sensitive), too large, unreadable, unsafe, unstable, or engine
 * failure — and each one costs coverage completeness
 * downstream. No status here is, or implies, a finding about
 * anything but the scan itself.
 */
final class HeuristicFileResult
{
    public const SCANNED               = 'scanned';
    public const SCANNED_WITH_SIGNALS  = 'scanned_with_signals';
    public const SKIPPED_NOT_ELIGIBLE  = 'skipped_not_eligible';
    public const SKIPPED_SENSITIVE     = 'skipped_sensitive';
    public const TOO_LARGE             = 'too_large';
    public const UNREADABLE            = 'unreadable';
    public const UNSAFE_TARGET         = 'unsafe_target';
    public const UNSTABLE              = 'unstable';
    public const FAILED                = 'failed';

    /**
     * @var string
     */
    private $status;

    /**
     * @var HeuristicObservation[]
     */
    private $observations;

    /**
     * @var int Content bytes actually streamed for this file.
     */
    private $bytes_scanned;

    /**
     * @param HeuristicObservation[] $observations Already validated observations.
     */
    private function __construct(string $status, array $observations, int $bytes_scanned)
    {
        $this->status        = $status;
        $this->observations  = $observations;
        $this->bytes_scanned = $bytes_scanned;
    }

    /**
     * @param array<array-key,mixed> $observations
     *
     * @throws \InvalidArgumentException On status/observation mismatch.
     */
    public static function create(string $status, array $observations, int $bytes_scanned): self
    {
        if ($status !== self::SCANNED
            && $status !== self::SCANNED_WITH_SIGNALS
            && $status !== self::SKIPPED_NOT_ELIGIBLE
            && $status !== self::SKIPPED_SENSITIVE
            && $status !== self::TOO_LARGE
            && $status !== self::UNREADABLE
            && $status !== self::UNSAFE_TARGET
            && $status !== self::UNSTABLE
            && $status !== self::FAILED) {
            throw new \InvalidArgumentException('Invalid file scan status.');
        }

        if ($bytes_scanned < 0) {
            throw new \InvalidArgumentException('Scanned bytes must be non-negative.');
        }

        $clean = [];

        foreach ($observations as $observation) {
            if (!$observation instanceof HeuristicObservation) {
                throw new \InvalidArgumentException('File observations must be heuristic observations.');
            }

            $clean[] = $observation;
        }

        if (($status === self::SCANNED_WITH_SIGNALS) !== ($clean !== [])) {
            throw new \InvalidArgumentException('Observations must accompany signals only.');
        }

        return new self($status, $clean, $bytes_scanned);
    }

    /**
     * @param HeuristicObservation[] $observations
     */
    public static function matched(array $observations, int $bytes_scanned): self
    {
        return self::create(self::SCANNED_WITH_SIGNALS, $observations, $bytes_scanned);
    }

    public static function scanned(int $bytes_scanned): self
    {
        return self::create(self::SCANNED, [], $bytes_scanned);
    }

    public static function skipped(string $status): self
    {
        return self::create($status, [], 0);
    }

    public function status(): string
    {
        return $this->status;
    }

    /**
     * @return HeuristicObservation[]
     */
    public function observations(): array
    {
        return $this->observations;
    }

    public function bytes_scanned(): int
    {
        return $this->bytes_scanned;
    }

    public function has_signals(): bool
    {
        return $this->status === self::SCANNED_WITH_SIGNALS;
    }

    /**
     * Whether this outcome leaves coverage incomplete (anything
     * but a stable completed scan or a policy skip).
     */
    public function costs_completeness(): bool
    {
        return $this->status !== self::SCANNED
            && $this->status !== self::SCANNED_WITH_SIGNALS
            && $this->status !== self::SKIPPED_NOT_ELIGIBLE
            && $this->status !== self::SKIPPED_SENSITIVE;
    }
}
