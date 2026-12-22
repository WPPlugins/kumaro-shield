<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Immutable bounded historical reputation assessment (M7.7).
 *
 * Describes what bounded history says about a pseudonymous
 * actor — never who the actor is, never the actor's
 * character, never what to do. The score (0..100) is
 * always accompanied by contributing families, reason
 * codes, confidence, model version, and decay class: a
 * naked number is unrepresentable (describe() bundles
 * them; create() requires them).
 *
 * Absent history (unknown actors, missing rows, expired
 * rows) reads as neutral with LOW confidence and no
 * families — "neutral / insufficient history", never
 * "good reputation". Absence of evidence is not evidence
 * of goodness, and no positive language exists here.
 */
final class ReputationAssessment
{
    public const CONFIDENCE_LOW = 'low';

    public const CONFIDENCE_MEDIUM = 'medium';

    public const CONFIDENCE_HIGH = 'high';

    /**
     * History span at/above which corroborated evidence
     * counts as mature for confidence purposes.
     */
    public const MATURITY_SECONDS = 3600;

    /**
     * @var bool
     */
    private $present;

    /**
     * @var int
     */
    private $score;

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
     * @var bool Underlying history unavailable (store
     *     failure or cap refusal): intelligence degraded.
     */
    private $degraded;

    /**
     * @var bool Stored values saturated: precision reduced.
     */
    private $saturated;

    /**
     * @param array<int,string> $families
     * @param array<int,string> $reasons
     */
    private function __construct(
        bool $present,
        int $score,
        string $band,
        string $confidence,
        array $families,
        array $reasons,
        ?string $decay_class,
        ?int $history_age,
        bool $degraded,
        bool $saturated
    ) {
        $this->present      = $present;
        $this->score        = $score;
        $this->band         = $band;
        $this->confidence   = $confidence;
        $this->families     = $families;
        $this->reasons      = $reasons;
        $this->decay_class  = $decay_class;
        $this->history_age  = $history_age;
        $this->degraded     = $degraded;
        $this->saturated    = $saturated;
    }

    /**
     * @param mixed $present
     * @param mixed $score 0..100.
     * @param mixed $band Must equal the band for $score.
     * @param mixed $confidence
     * @param mixed $families Closed family names (deduped, sorted).
     * @param mixed $reasons Closed reason codes (deduped, capped).
     * @param mixed $decay_class
     * @param mixed $history_age
     * @param mixed $degraded
     * @param mixed $saturated
     * @throws \InvalidArgumentException On any out-of-contract input.
     */
    public static function create(
        $present,
        $score,
        $band,
        $confidence,
        $families,
        $reasons,
        $decay_class,
        $history_age,
        $degraded = false,
        $saturated = false
    ): self {
        if (!is_int($score) || $score < 0 || $score > ReputationModel::MAX_SCORE) {
            throw new \InvalidArgumentException('Reputation assessment score is out of range.');
        }

        $bands = [
            ReputationModel::BAND_NEUTRAL,
            ReputationModel::BAND_WATCH,
            ReputationModel::BAND_ELEVATED,
            ReputationModel::BAND_HIGH,
        ];

        if (!is_string($band) || !in_array($band, $bands, true)) {
            throw new \InvalidArgumentException('Reputation assessment band is not recognized.');
        }

        if ($band !== ReputationModel::band_for_score($score)) {
            throw new \InvalidArgumentException('Reputation assessment band does not match its score.');
        }

        if (!is_string($confidence)
            || !in_array($confidence, [self::CONFIDENCE_LOW, self::CONFIDENCE_MEDIUM, self::CONFIDENCE_HIGH], true)) {
            throw new \InvalidArgumentException('Reputation assessment confidence is not recognized.');
        }

        if (!is_array($families)) {
            throw new \InvalidArgumentException('Reputation assessment families must be an array.');
        }

        $clean_families = [];

        foreach ($families as $family) {
            if (!is_string($family) || !EvidenceFamily::is_valid($family)) {
                throw new \InvalidArgumentException('Reputation assessment family is not recognized.');
            }

            if (!in_array($family, $clean_families, true)) {
                $clean_families[] = $family;
            }
        }

        sort($clean_families);

        if (!is_array($reasons)) {
            throw new \InvalidArgumentException('Reputation assessment reasons must be an array.');
        }

        $deduped = [];

        foreach ($reasons as $reason) {
            if (!is_string($reason) || !AbuseSignalReason::is_valid($reason)) {
                throw new \InvalidArgumentException('Reputation assessment reason is not recognized.');
            }

            if (!in_array($reason, $deduped, true)) {
                $deduped[] = $reason;
            }

            if (count($deduped) > AbuseSignalReason::MAX_REASONS) {
                throw new \InvalidArgumentException('Reputation assessment carries too many reasons.');
            }
        }

        $decay_classes = [
            ReputationModel::DECAY_FRESH,
            ReputationModel::DECAY_RECENT,
            ReputationModel::DECAY_AGED,
            ReputationModel::DECAY_EXPIRED,
        ];

        if ($decay_class !== null && (!is_string($decay_class) || !in_array($decay_class, $decay_classes, true))) {
            throw new \InvalidArgumentException('Reputation assessment decay class is not recognized.');
        }

        if ($history_age !== null && (!is_int($history_age) || $history_age < 0)) {
            throw new \InvalidArgumentException('Reputation assessment history age is out of range.');
        }

        return new self(
            (bool) $present,
            $score,
            $band,
            $confidence,
            $clean_families,
            $deduped,
            $decay_class,
            $history_age,
            (bool) $degraded,
            (bool) $saturated
        );
    }

    /**
     * No persistent actor key, no history: the unknown /
     * missing / expired shape. Neutral band, LOW
     * confidence, zero families, zero reason claims.
     */
    public static function absent(): self
    {
        return new self(
            false,
            0,
            ReputationModel::BAND_NEUTRAL,
            self::CONFIDENCE_LOW,
            [],
            [],
            ReputationModel::DECAY_EXPIRED,
            null,
            false,
            false
        );
    }

    /**
     * Assess a decayed history view with its evidence
     * context. Decayed levels come from the updater view;
     * context (authentication, trust, privilege, input
     * confidence, history span) comes from the evidence
     * and the viewed state.
     *
     * @param array<string,int> $decayed_levels Family => decayed level.
     */
    public static function from_decay(
        array $decayed_levels,
        ReputationState $view,
        ReputationEvidence $evidence,
        int $now,
        bool $degraded = false
    ): self {
        AbuseWindow::assert_sane_timestamp($now);

        $score = ReputationModel::score_levels($decayed_levels);

        $families = [];

        foreach (ReputationModel::family_caps() as $family => $cap) {
            $value = isset($decayed_levels[$family]) ? (int) $decayed_levels[$family] : 0;

            if ($value > 0) {
                $families[] = $family;
            }
        }

        sort($families);

        $elapsed = $now - $view->last_update();

        if ($elapsed < 0) {
            $elapsed = 0;
        }

        $saturated = $view->is_saturated() || $evidence->is_saturated();
        $mature    = $view->last_update() - $view->first_seen() >= self::MATURITY_SECONDS;
        $anonymous = !$evidence->observation()->is_authenticated();
        $multi     = count($families) >= 2;

        $reasons = self::history_reasons($families, $elapsed, $score, $anonymous, $multi, $evidence, $degraded, $saturated);

        $confidence = self::confidence_for(
            $score,
            $families,
            $mature,
            $anonymous && $multi,
            $evidence->observation()->is_privileged(),
            $degraded,
            $saturated,
            self::has_low_input($families, $evidence)
        );

        return new self(
            true,
            $score,
            ReputationModel::band_for_score($score),
            $confidence,
            $families,
            $reasons,
            ReputationModel::decay_class($elapsed),
            $elapsed,
            $degraded,
            $saturated
        );
    }

    /**
     * Shared confidence doctrine (also used by risk):
     * degraded/saturated/empty evidence reads LOW;
     * single dimensions, privilege, and NAT ambiguity cap
     * at MEDIUM; HIGH needs multiple corroborated mature
     * families with no low-quality input.
     *
     * @param array<int,string> $families
     */
    public static function confidence_for(
        int $score,
        array $families,
        bool $mature,
        bool $nat_ambiguous,
        bool $privileged,
        bool $degraded,
        bool $saturated,
        bool $low_input
    ): string {
        if ($degraded || $saturated || $score <= 0 || count($families) === 0) {
            return self::CONFIDENCE_LOW;
        }

        if (count($families) < 2 || $privileged || $nat_ambiguous || $low_input) {
            return self::CONFIDENCE_MEDIUM;
        }

        return $mature ? self::CONFIDENCE_HIGH : self::CONFIDENCE_MEDIUM;
    }

    /**
     * @param array<int,string> $families
     * @return array<int,string> Prioritized, capped reasons.
     */
    private static function history_reasons(
        array $families,
        int $elapsed,
        int $score,
        bool $anonymous,
        bool $multi,
        ReputationEvidence $evidence,
        bool $degraded,
        bool $saturated
    ): array {
        $reasons = [];

        if ($multi) {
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

        if ($score > 0 && $elapsed < ReputationModel::DECAY_FRESH_SECONDS) {
            $reasons[] = AbuseSignalReason::RECENT_REINFORCEMENT;
        } elseif ($score > 0) {
            $reasons[] = AbuseSignalReason::DECAYED_HISTORY;
        }

        if ($anonymous && $multi) {
            $reasons[] = AbuseSignalReason::NAT_AMBIGUITY;
        }

        if ($evidence->trust()->is_trusted() && $score > 0) {
            $reasons[] = AbuseSignalReason::EXPECTED_CONTEXT;
        }

        if ($evidence->observation()->is_privileged() && $score > 0) {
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

    public function is_present(): bool
    {
        return $this->present;
    }

    public function score(): int
    {
        return $this->score;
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
        return ReputationModel::REPUTATION_MODEL_VERSION;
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
     * Bounded explainability: band, score WITH its
     * evidence (families, reasons), confidence, model
     * version, history age/decay class, flags. The score
     * never travels without this envelope.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'present'       => $this->present,
            'score'         => $this->score,
            'band'          => $this->band,
            'confidence'    => $this->confidence,
            'families'      => $this->families(),
            'reasons'       => $this->reasons(),
            'model_version' => $this->model_version(),
            'decay_class'   => $this->decay_class,
            'history_age'   => $this->history_age,
            'degraded'      => $this->degraded,
            'saturated'     => $this->saturated,
        ];
    }
}
