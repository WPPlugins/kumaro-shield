<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Immutable bounded risk assessment (M7.7).
 *
 * Current bounded concern derived from current behavior,
 * historical reputation, evidence completeness, context,
 * and confidence. The three scores stay conceptually
 * distinct: CURRENT_BEHAVIOR (this window alone),
 * HISTORICAL_REPUTATION (decayed history alone), and
 * COMBINED_RISK (the headroom-capped fold). The band
 * always describes the combined score — and the band is
 * intelligence, never instruction: no field here can
 * express response, and no gate consumes this object.
 */
final class RiskAssessment
{
    public const CONFIDENCE_LOW = 'low';

    public const CONFIDENCE_MEDIUM = 'medium';

    public const CONFIDENCE_HIGH = 'high';

    /**
     * @var int
     */
    private $history_score;

    /**
     * @var int
     */
    private $current_score;

    /**
     * @var int
     */
    private $combined_score;

    /**
     * @var string
     */
    private $band;

    /**
     * @var string
     */
    private $confidence;

    /**
     * @var array<int,string> Contributing families, sorted.
     */
    private $families;

    /**
     * @var array<int,string>
     */
    private $reasons;

    /**
     * @var string|null
     */
    private $decay_class;

    /**
     * @var int|null Seconds since the last reinforcing update.
     */
    private $history_age;

    /**
     * @var bool
     */
    private $degraded;

    /**
     * @var bool
     */
    private $saturated;

    /**
     * @param array<int,string> $families
     * @param array<int,string> $reasons
     */
    private function __construct(
        int $history_score,
        int $current_score,
        int $combined_score,
        string $band,
        string $confidence,
        array $families,
        array $reasons,
        ?string $decay_class,
        ?int $history_age,
        bool $degraded,
        bool $saturated
    ) {
        $this->history_score  = $history_score;
        $this->current_score  = $current_score;
        $this->combined_score = $combined_score;
        $this->band           = $band;
        $this->confidence     = $confidence;
        $this->families       = $families;
        $this->reasons        = $reasons;
        $this->decay_class    = $decay_class;
        $this->history_age    = $history_age;
        $this->degraded       = $degraded;
        $this->saturated      = $saturated;
    }

    /**
     * Combine decayed history with current steps under the
     * caller's evidence context.
     *
     * @param array<string,int> $decayed_history Family => decayed level.
     * @param array<string,int> $current_steps Family => current step.
     * @throws \InvalidArgumentException On out-of-contract input.
     */
    public static function assess(
        array $decayed_history,
        array $current_steps,
        ReputationEvidence $evidence,
        int $history_age,
        bool $history_present,
        bool $mature,
        bool $degraded = false,
        bool $saturated = false
    ): self {
        if ($history_age < 0) {
            throw new \InvalidArgumentException('Risk history age is out of range.');
        }

        $history_score = ReputationModel::score_levels($decayed_history);
        $current_score = ReputationModel::score_levels($current_steps);

        $combined_levels = RiskModel::combine($decayed_history, $current_steps);

        $families = [];

        foreach (ReputationModel::family_caps() as $family => $cap) {
            $value = isset($combined_levels[$family]) ? (int) $combined_levels[$family] : 0;

            if ($value > 0) {
                $families[] = $family;
            }
        }

        sort($families);

        $anonymous = !$evidence->observation()->is_authenticated();

        $combined_score = ReputationModel::score_levels($combined_levels);
        $combined_score = RiskModel::apply_nat_weak_cap(
            $combined_score,
            $anonymous,
            count($families),
            $evidence->max_rank()
        );

        $nat_ambiguous = $anonymous && count($families) >= 2;

        $reasons = self::risk_reasons(
            $families,
            $history_score,
            $current_score,
            $history_age,
            $history_present,
            $nat_ambiguous,
            $evidence,
            $degraded,
            $saturated || $evidence->is_saturated()
        );

        $confidence = ReputationAssessment::confidence_for(
            $combined_score,
            $families,
            $mature,
            $nat_ambiguous,
            $evidence->observation()->is_privileged(),
            $degraded,
            $saturated || $evidence->is_saturated(),
            self::has_low_input($families, $evidence)
        );

        if ($degraded) {
            $confidence = self::CONFIDENCE_LOW;
        }

        return new self(
            $history_score,
            $current_score,
            $combined_score,
            RiskModel::band_for_score($combined_score),
            $confidence,
            $families,
            $reasons,
            ReputationModel::decay_class($history_age),
            $history_age,
            $degraded,
            $saturated || $evidence->is_saturated()
        );
    }

    /**
     * Degraded shape: history unavailable, so only the
     * current window informs — at LOW confidence, never
     * stronger for the failure.
     *
     * @param array<string,int> $current_steps Family => current step.
     */
    public static function degraded(array $current_steps, ReputationEvidence $evidence): self
    {
        $families = [];

        foreach (ReputationModel::family_caps() as $family => $cap) {
            $value = isset($current_steps[$family]) ? (int) $current_steps[$family] : 0;

            if ($value > 0) {
                $families[] = $family;
            }
        }

        sort($families);

        $current_score = ReputationModel::score_levels($current_steps);

        $reasons = [AbuseSignalReason::DEGRADED_EVIDENCE];

        if ($evidence->trust()->is_trusted() && $current_score > 0) {
            $reasons[] = AbuseSignalReason::EXPECTED_CONTEXT;
        }

        if ($evidence->observation()->is_privileged() && $current_score > 0) {
            $reasons[] = AbuseSignalReason::PRIVILEGED_CONTEXT;
        }

        return new self(
            0,
            $current_score,
            $current_score,
            RiskModel::band_for_score($current_score),
            self::CONFIDENCE_LOW,
            $families,
            $reasons,
            null,
            null,
            true,
            $evidence->is_saturated()
        );
    }

    /**
     * @param array<int,string> $families
     * @return array<int,string> Prioritized, capped reasons.
     */
    private static function risk_reasons(
        array $families,
        int $history_score,
        int $current_score,
        int $history_age,
        bool $history_present,
        bool $nat_ambiguous,
        ReputationEvidence $evidence,
        bool $degraded,
        bool $saturated
    ): array {
        $reasons = [];

        if (count($families) >= 2) {
            $reasons[] = AbuseSignalReason::MULTI_FAMILY_HISTORY;
        }

        $family_reasons = [
            EvidenceFamily::FREQUENCY      => AbuseSignalReason::FREQUENCY_HISTORY,
            EvidenceFamily::PROBING        => AbuseSignalReason::PROBING_HISTORY,
            EvidenceFamily::AUTHENTICATION => AbuseSignalReason::AUTH_HISTORY,
            EvidenceFamily::WAF            => AbuseSignalReason::WAF_HISTORY,
        ];

        foreach ($family_reasons as $family => $reason) {
            if (in_array($family, $families, true)) {
                $reasons[] = $reason;
            }
        }

        if ($current_score > 0) {
            $reasons[] = AbuseSignalReason::RECENT_REINFORCEMENT;
        } elseif ($history_score > 0 && $history_present) {
            $reasons[] = AbuseSignalReason::DECAYED_HISTORY;
        }

        if ($nat_ambiguous) {
            $reasons[] = AbuseSignalReason::NAT_AMBIGUITY;
        }

        if ($evidence->trust()->is_trusted() && (count($families) > 0)) {
            $reasons[] = AbuseSignalReason::EXPECTED_CONTEXT;
        }

        if ($evidence->observation()->is_privileged() && (count($families) > 0)) {
            $reasons[] = AbuseSignalReason::PRIVILEGED_CONTEXT;
        }

        if ($degraded) {
            $reasons[] = AbuseSignalReason::DEGRADED_EVIDENCE;
        }

        if ($saturated) {
            $reasons[] = AbuseSignalReason::SATURATED_COUNTER;
        }

        return array_slice($reasons, 0, AbuseSignalReason::MAX_REASONS);
    }

    /**
     * @param array<int,string> $families
     */
    private static function has_low_input(array $families, ReputationEvidence $evidence): bool
    {
        $frequency = $evidence->frequency();

        if (in_array(EvidenceFamily::FREQUENCY, $families, true)
            && $frequency !== null
            && $frequency->confidence() === FrequencyAssessment::CONFIDENCE_LOW) {
            return true;
        }

        $probing = $evidence->probing();

        if (in_array(EvidenceFamily::PROBING, $families, true)
            && $probing !== null
            && $probing->confidence() === ProbingAssessment::CONFIDENCE_LOW) {
            return true;
        }

        return false;
    }

    public function history_score(): int
    {
        return $this->history_score;
    }

    public function current_score(): int
    {
        return $this->current_score;
    }

    public function combined_score(): int
    {
        return $this->combined_score;
    }

    public function band(): string
    {
        return $this->band;
    }

    public function confidence(): string
    {
        return $this->confidence;
    }

    /**
     * @return array<int,string> Defensive copy.
     */
    public function families(): array
    {
        $copy = [];

        foreach ($this->families as $family) {
            $copy[] = $family;
        }

        return $copy;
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
        return RiskModel::RISK_MODEL_VERSION;
    }

    public function decay_class(): ?string
    {
        return $this->decay_class;
    }

    public function history_age(): ?int
    {
        return $this->history_age;
    }

    public function is_degraded(): bool
    {
        return $this->degraded;
    }

    public function is_saturated(): bool
    {
        return $this->saturated;
    }

    /**
     * Bounded explainability: three distinct scores
     * (current, historical, combined), the band WITH its
     * evidence, confidence, model version, decay class.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'history_score'  => $this->history_score,
            'current_score'  => $this->current_score,
            'combined_score' => $this->combined_score,
            'band'           => $this->band,
            'confidence'     => $this->confidence,
            'families'       => $this->families(),
            'reasons'        => $this->reasons(),
            'model_version'  => $this->model_version(),
            'decay_class'    => $this->decay_class,
            'history_age'    => $this->history_age,
            'degraded'       => $this->degraded,
            'saturated'      => $this->saturated,
        ];
    }
}
