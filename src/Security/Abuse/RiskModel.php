<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Bounded risk-combination model (M7.7).
 *
 * Reputation answers "what does history say"; risk answers
 * "how concerning is this moment given history, current
 * behavior, completeness, context, and confidence". The
 * two are materially separate models — aggregation vs
 * combination — so risk carries its own version
 * (RISK_MODEL_VERSION), independent of
 * REPUTATION_MODEL_VERSION.
 *
 * Combination rule (documented, no magic): per family,
 * combined = min(cap, decayed_history + current_step);
 * combined_score = sum of combined families. The current
 * step uses the exact ReputationModel step table, so one
 * window of evidence is worth the same in risk display
 * and in stored updates. There is no cross-family bonus
 * and no cutoff: RISK != VERDICT, RISK !=
 * ENFORCEMENT, and no statement of the form
 * "risk >= X implies action" exists anywhere in M7.7.
 *
 * NAT guard: anonymous (unauthenticated) weak
 * single-family evidence — at most one contributing
 * family with current ranks at ELEVATED or below — is
 * capped at the top of WATCH. Shared exits legitimately
 * pile up, so weak aggregates can never read strongest;
 * strong multi-dimensional evidence remains
 * representable (with explicit nat_ambiguity), because
 * NAT is uncertainty, not a bypass.
 */
final class RiskModel
{
    public const RISK_MODEL_VERSION = 1;

    public const BAND_NEUTRAL = 'neutral';

    public const BAND_WATCH = 'watch';

    public const BAND_ELEVATED = 'elevated';

    public const BAND_HIGH = 'high';

    public const BAND_NEUTRAL_MAX = 9;

    public const BAND_WATCH_MAX = 29;

    public const BAND_ELEVATED_MAX = 59;

    public const MAX_SCORE = 100;

    /**
     * Ceiling for anonymous weak single-family evidence.
     * Equals the top of WATCH by construction.
     */
    public const NAT_WEAK_SCORE_CAP = 29;

    private function __construct()
    {
    }

    /**
     * @throws \InvalidArgumentException On out-of-range scores.
     */
    public static function band_for_score(int $score): string
    {
        if ($score < 0 || $score > self::MAX_SCORE) {
            throw new \InvalidArgumentException('Risk score is out of range.');
        }

        if ($score <= self::BAND_NEUTRAL_MAX) {
            return self::BAND_NEUTRAL;
        }

        if ($score <= self::BAND_WATCH_MAX) {
            return self::BAND_WATCH;
        }

        if ($score <= self::BAND_ELEVATED_MAX) {
            return self::BAND_ELEVATED;
        }

        return self::BAND_HIGH;
    }

    /**
     * Per-family headroom fold shared with stored updates:
     * combined never exceeds the family cap, so current
     * behavior plus history saturate instead of
     * overflowing. All values saturate safely (no integer
     * overflow: inputs are bounded levels and steps).
     *
     * @param array<string,int> $decayed_history Family => decayed level.
     * @param array<string,int> $current_steps Family => current step.
     * @return array<string,int> Family => combined level.
     */
    public static function combine(array $decayed_history, array $current_steps): array
    {
        return ReputationModel::fold_levels($decayed_history, $current_steps);
    }

    /**
     * NAT weak-evidence guard. Applies only when the
     * current observation is unauthenticated AND the
     * combined evidence spans at most one family AND the
     * strongest current rank is ELEVATED or below.
     * Anything stronger or broader passes through with
     * explicit ambiguity instead of a bypass.
     */
    public static function apply_nat_weak_cap(
        int $score,
        bool $anonymous,
        int $contributing_families,
        int $max_current_rank
    ): int {
        if ($anonymous && $contributing_families <= 1 && $max_current_rank <= 2) {
            return $score > self::NAT_WEAK_SCORE_CAP ? self::NAT_WEAK_SCORE_CAP : $score;
        }

        return $score;
    }
}
