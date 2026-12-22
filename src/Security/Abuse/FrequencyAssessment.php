<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Immutable frequency assessment (M7.4).
 *
 * A descriptive banding of observed frequency — explicitly
 * NOT a verdict. By construction this object carries no
 * finding about intent, no automation verdict, no refusal
 * instruction, and no action field: a HIGH band describes
 * concentration only, so no later milestone can mistake an
 * assessment for authority without adding a separate,
 * reviewed gate.
 *
 * HIGH_FREQUENCY != ABUSE. Concentration is evidence about
 * behavior, never proof of intent, identity, or response.
 */
final class FrequencyAssessment
{
    public const INSUFFICIENT_EVIDENCE = 'insufficient_evidence';
    public const EXPECTED              = 'expected';
    public const ELEVATED              = 'elevated';
    public const HIGH                  = 'high';
    public const EXTREME               = 'extreme';

    public const CONFIDENCE_LOW    = 'low';
    public const CONFIDENCE_MEDIUM = 'medium';
    public const CONFIDENCE_HIGH   = 'high';

    /**
     * @var string
     */
    private $state;

    /**
     * @var string
     */
    private $window;

    /**
     * @var int
     */
    private $count;

    /**
     * @var int|null Bounded integer pace, or null when unknowable.
     */
    private $rate_per_minute;

    /**
     * @var string
     */
    private $confidence;

    /**
     * @var array<int,string>
     */
    private $reasons;

    /**
     * @var int
     */
    private $model_version;

    /**
     * @var bool Corroborated by a second window (set by the
     *     corroboration step, never by the single-window
     *     assessor).
     */
    private $corroborated;

    /**
     * @param array<int,string> $reasons
     */
    private function __construct(
        string $state,
        string $window,
        int $count,
        ?int $rate_per_minute,
        string $confidence,
        array $reasons,
        bool $corroborated
    ) {
        $this->state           = $state;
        $this->window          = $window;
        $this->count           = $count;
        $this->rate_per_minute = $rate_per_minute;
        $this->confidence      = $confidence;
        $this->reasons         = $reasons;
        $this->model_version   = FrequencyBands::FREQUENCY_MODEL_VERSION;
        $this->corroborated    = $corroborated;
    }

    /**
     * @param mixed $state
     * @param mixed $window
     * @param mixed $count
     * @param mixed $rate_per_minute
     * @param mixed $confidence
     * @param mixed $reasons Closed reason codes (deduped, capped).
     * @param mixed $corroborated
     * @throws \InvalidArgumentException On any out-of-contract input.
     */
    public static function create($state, $window, $count, $rate_per_minute, $confidence, $reasons, $corroborated = false): self
    {
        $states = [
            self::INSUFFICIENT_EVIDENCE,
            self::EXPECTED,
            self::ELEVATED,
            self::HIGH,
            self::EXTREME,
        ];

        if (!is_string($state) || !in_array($state, $states, true)) {
            throw new \InvalidArgumentException('Frequency assessment state is not recognized.');
        }

        if (!is_string($window) || ($window !== AbuseWindow::BURST && $window !== AbuseWindow::BEHAVIOR)) {
            throw new \InvalidArgumentException('Frequency assessment window must be burst or behavior.');
        }

        if (!is_int($count) || !AbuseCounter::is_valid_value($count)) {
            throw new \InvalidArgumentException('Frequency assessment count is out of range.');
        }

        if (!is_null($rate_per_minute) && (!is_int($rate_per_minute) || $rate_per_minute < 0)) {
            throw new \InvalidArgumentException('Frequency assessment rate is out of range.');
        }

        if (!is_string($confidence)
            || !in_array($confidence, [self::CONFIDENCE_LOW, self::CONFIDENCE_MEDIUM, self::CONFIDENCE_HIGH], true)) {
            throw new \InvalidArgumentException('Frequency assessment confidence is not recognized.');
        }

        if (!is_array($reasons)) {
            throw new \InvalidArgumentException('Frequency assessment reasons must be an array.');
        }

        $deduped = [];

        foreach ($reasons as $reason) {
            if (!is_string($reason) || !AbuseSignalReason::is_valid($reason)) {
                throw new \InvalidArgumentException('Frequency assessment reason is not recognized.');
            }

            if (!in_array($reason, $deduped, true)) {
                $deduped[] = $reason;
            }

            if (count($deduped) > AbuseSignalReason::MAX_REASONS) {
                throw new \InvalidArgumentException('Frequency assessment carries too many reasons.');
            }
        }

        return new self($state, $window, $count, $rate_per_minute, $confidence, $deduped, (bool) $corroborated);
    }

    public function state(): string
    {
        return $this->state;
    }

    public function window(): string
    {
        return $this->window;
    }

    public function count(): int
    {
        return $this->count;
    }

    public function rate_per_minute(): ?int
    {
        return $this->rate_per_minute;
    }

    public function confidence(): string
    {
        return $this->confidence;
    }

    /**
     * @return array<int,string> Defensive copy.
     */
    public function reasons(): array
    {
        $copy = [];

        foreach ($this->reasons as $reason) {
            $copy[] = $reason;
        }

        return $copy;
    }

    public function model_version(): int
    {
        return $this->model_version;
    }

    public function is_corroborated(): bool
    {
        return $this->corroborated;
    }

    /**
     * Rank for deterministic combination (higher = stronger
     * observed concentration — never "worse", never "riskier";
     * the vocabulary of this layer stays descriptive).
     */
    public function rank(): int
    {
        $ranks = [
            self::INSUFFICIENT_EVIDENCE => 0,
            self::EXPECTED              => 1,
            self::ELEVATED              => 2,
            self::HIGH                  => 3,
            self::EXTREME               => 4,
        ];

        return $ranks[$this->state];
    }

    /**
     * Bounded safe metadata: band, pace, confidence, reasons,
     * model version. Explainable without sensitive data.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'state'           => $this->state,
            'window'          => $this->window,
            'count'           => $this->count,
            'rate_per_minute' => $this->rate_per_minute,
            'confidence'      => $this->confidence,
            'reasons'         => $this->reasons(),
            'model_version'   => $this->model_version,
            'corroborated'    => $this->corroborated,
        ];
    }
}
