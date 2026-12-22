<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Immutable bounded probing assessment (M7.5).
 *
 * Describes how closely an actor's structural outcomes
 * resemble systematic discovery — never whether the actor
 * is hostile, automated, or actionable. The five states are
 * deliberately the same descriptive vocabulary as frequency
 * assessment (insufficient/expected/elevated/high/extreme)
 * so later milestones can reason uniformly, but the payload
 * differs: missing counts, diversity, concentration, and the
 * corroboration trail instead of pace.
 *
 * PROBING_SIGNAL != ACTOR_VERDICT (no such field exists).
 * ENUMERATION_SIGNAL != AUTOMATION_VERDICT.
 * 404 != PROBE (missing alone proves nothing).
 * PROBE != ACTION (no assessment carries response authority).
 */
final class ProbingAssessment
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
     * Probing model version, separate from state, classifier,
     * policy, and frequency versions: band changes here never
     * reinterpret stored counts, which carry no bands.
     */
    public const PROBING_MODEL_VERSION = 1;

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
    private $missing;

    /**
     * @var int Distinct families observed (0..10).
     */
    private $diversity;

    /**
     * @var int
     */
    private $total;

    /**
     * @var string
     */
    private $confidence;

    /**
     * @var array<int,string>
     */
    private $reasons;

    /**
     * @var bool Set by the corroboration step only.
     */
    private $corroborated;

    /**
     * @var bool Frequency evidence strengthened this result
     *     (structural evidence always came first).
     */
    private $frequency_boosted;

    /**
     * @param array<int,string> $reasons
     */
    private function __construct(
        string $state,
        string $window,
        int $missing,
        int $diversity,
        int $total,
        string $confidence,
        array $reasons,
        bool $corroborated,
        bool $frequency_boosted
    ) {
        $this->state             = $state;
        $this->window            = $window;
        $this->missing           = $missing;
        $this->diversity         = $diversity;
        $this->total             = $total;
        $this->confidence        = $confidence;
        $this->reasons           = $reasons;
        $this->corroborated      = $corroborated;
        $this->frequency_boosted = $frequency_boosted;
    }

    /**
     * @param mixed $state
     * @param mixed $window
     * @param mixed $missing
     * @param mixed $diversity 0..10.
     * @param mixed $total
     * @param mixed $confidence
     * @param mixed $reasons Closed reason codes (deduped, capped).
     * @param mixed $corroborated
     * @param mixed $frequency_boosted
     * @throws \InvalidArgumentException On any out-of-contract input.
     */
    public static function create(
        $state,
        $window,
        $missing,
        $diversity,
        $total,
        $confidence,
        $reasons,
        $corroborated = false,
        $frequency_boosted = false
    ): self {
        $states = [
            self::INSUFFICIENT_EVIDENCE,
            self::EXPECTED,
            self::ELEVATED,
            self::HIGH,
            self::EXTREME,
        ];

        if (!is_string($state) || !in_array($state, $states, true)) {
            throw new \InvalidArgumentException('Probing assessment state is not recognized.');
        }

        if (!is_string($window) || ($window !== AbuseWindow::BURST && $window !== AbuseWindow::BEHAVIOR)) {
            throw new \InvalidArgumentException('Probing assessment window must be burst or behavior.');
        }

        if (!is_int($missing) || !AbuseCounter::is_valid_value($missing)) {
            throw new \InvalidArgumentException('Probing assessment missing is out of range.');
        }

        if (!is_int($total) || !AbuseCounter::is_valid_value($total)) {
            throw new \InvalidArgumentException('Probing assessment total is out of range.');
        }

        if (!is_int($diversity) || $diversity < 0 || $diversity > 10) {
            throw new \InvalidArgumentException('Probing assessment diversity is out of range.');
        }

        if (!is_string($confidence)
            || !in_array($confidence, [self::CONFIDENCE_LOW, self::CONFIDENCE_MEDIUM, self::CONFIDENCE_HIGH], true)) {
            throw new \InvalidArgumentException('Probing assessment confidence is not recognized.');
        }

        if (!is_array($reasons)) {
            throw new \InvalidArgumentException('Probing assessment reasons must be an array.');
        }

        $deduped = [];

        foreach ($reasons as $reason) {
            if (!is_string($reason) || !AbuseSignalReason::is_valid($reason)) {
                throw new \InvalidArgumentException('Probing assessment reason is not recognized.');
            }

            if (!in_array($reason, $deduped, true)) {
                $deduped[] = $reason;
            }

            if (count($deduped) > AbuseSignalReason::MAX_REASONS) {
                throw new \InvalidArgumentException('Probing assessment carries too many reasons.');
            }
        }

        return new self($state, $window, $missing, $diversity, $total, $confidence, $deduped, (bool) $corroborated, (bool) $frequency_boosted);
    }

    public function state(): string
    {
        return $this->state;
    }

    public function window(): string
    {
        return $this->window;
    }

    public function missing(): int
    {
        return $this->missing;
    }

    public function diversity(): int
    {
        return $this->diversity;
    }

    public function total(): int
    {
        return $this->total;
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
        return self::PROBING_MODEL_VERSION;
    }

    public function is_corroborated(): bool
    {
        return $this->corroborated;
    }

    public function is_frequency_boosted(): bool
    {
        return $this->frequency_boosted;
    }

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
     * Bounded safe metadata: dimensions and trail.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'state'             => $this->state,
            'window'            => $this->window,
            'missing'           => $this->missing,
            'diversity'         => $this->diversity,
            'total'             => $this->total,
            'confidence'        => $this->confidence,
            'reasons'           => $this->reasons(),
            'model_version'     => self::PROBING_MODEL_VERSION,
            'corroborated'      => $this->corroborated,
            'frequency_boosted' => $this->frequency_boosted,
        ];
    }
}
