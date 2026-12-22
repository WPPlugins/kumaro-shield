<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Bounded reputation model registry (M7.7).
 *
 * The single auditable table of every numeric reputation
 * contribution: named source, bounded maximum, rationale,
 * decay, confidence behavior, and context behavior. There
 * are no weights to tune and no hidden constants anywhere
 * else in M7.7 — every number below is a documented
 * ceiling or step, and the per-family caps make any one
 * dimension structurally incapable of dominating.
 *
 * Contribution table (one row per evidence family):
 *
 * - FREQUENCY (M7.4 corroborated assessment rank):
 *   max 30. Rationale: sustained concentration is the most
 *   portable abuse precursor, but NAT exits pile roommates
 *   together, so one family alone can never reach HIGH.
 *   Steps by rank: ELEVATED +3, HIGH +6, EXTREME +10 per
 *   DISTINCT evidence window, accumulated to the cap.
 *   Decay: linear to zero over the reputation window.
 *   Confidence: LOW-confidence input halves the step
 *   (thin samples stay quiet); HIGH input never raises
 *   confidence above MEDIUM alone.
 *   Context: server-trusted automation halves the step
 *   (expected chattiness, never erasure); privileged
 *   context halves the step (lockout guard, never bypass).
 * - PROBING (M7.5 STRUCTURAL assessment rank, never the
 *   frequency-boosted form — the boost restates M7.4 pace,
 *   and counting it here would count frequency twice):
 *   max 30, same steps/decay/confidence/context as
 *   FREQUENCY. Rationale: diverse missing-resource
 *   discovery corroborates concentration independently.
 * - AUTHENTICATION (bounded M3 summary: failures observed
 *   in the current window): max 20, +4 per distinct
 *   window with observed failures. Rationale: credential
 *   abuse leaves failure traces, but typos exist, so the
 *   ceiling sits below either behavioral family. Decay:
 *   same linear decay. Confidence: boolean evidence, so
 *   it never lifts confidence alone (treated as MEDIUM
 *   input). Context: privileged halves; trust does not
 *   dampen (failures stay failures).
 * - WAF (bounded M6 summary, STRONG only: high severity
 *   or high confidence — the exact M7.6 bar, shared test):
 *   max 20, +6 per distinct window with strong WAF.
 *   Rationale: strong content findings corroborate
 *   behavioral evidence; weak observations are context,
 *   never points. Decay/confidence/context as AUTH.
 *
 * Score (0..100, always accompanied by families and
 * reasons — never naked): the sum of decayed family
 * levels. Maximum 30+30+20+20 = 100 exactly. The
 * strongest single family caps at 30, below the HIGH
 * band floor (60), so HIGH structurally requires at
 * least two independent families. That is a theorem of
 * the caps, not a tuning accident.
 *
 * REPUTATION != IDENTITY, != MALICIOUSNESS. This model
 * versions historical aggregation only
 * (REPUTATION_MODEL_VERSION); risk combination lives in
 * RiskModel under its own version.
 */
final class ReputationModel
{
    public const REPUTATION_MODEL_VERSION = 1;

    /**
     * Reputation window in seconds. Identical to the M7.2
     * reputation window by contract (asserted by tests);
     * M7.7 introduces no client-controlled windows.
     */
    public const WINDOW_SECONDS = 86400;

    /**
     * Per-family contribution ceilings. No family may
     * exceed its cap; the sum of caps is exactly 100.
     */
    public const CAP_FREQUENCY = 30;

    public const CAP_PROBING = 30;

    public const CAP_AUTHENTICATION = 20;

    public const CAP_WAF = 20;

    public const MAX_SCORE = 100;

    /**
     * Per-window rank steps (ELEVATED/HIGH/EXTREME).
     * EXPECTED and INSUFFICIENT contribute zero: quiet
     * stays quiet, and thin evidence never accumulates.
     */
    public const STEP_ELEVATED = 3;

    public const STEP_HIGH = 6;

    public const STEP_EXTREME = 10;

    public const STEP_AUTH = 4;

    public const STEP_WAF = 6;

    /**
     * Descriptive reputation bands (closed). No band
     * carries response meaning; HIGH is still exactly
     * zero enforcement authority.
     */
    public const BAND_NEUTRAL = 'neutral';

    public const BAND_WATCH = 'watch';

    public const BAND_ELEVATED = 'elevated';

    public const BAND_HIGH = 'high';

    public const BAND_NEUTRAL_MAX = 9;

    public const BAND_WATCH_MAX = 29;

    public const BAND_ELEVATED_MAX = 59;

    /**
     * Decay-class boundaries: fresh (<1h since the last
     * reinforcing update), recent (<6h), aged (<window),
     * expired (>= window, reads as absent).
     */
    public const DECAY_FRESH_SECONDS = 3600;

    public const DECAY_RECENT_SECONDS = 21600;

    public const DECAY_FRESH = 'fresh';

    public const DECAY_RECENT = 'recent';

    public const DECAY_AGED = 'aged';

    public const DECAY_EXPIRED = 'expired';

    private function __construct()
    {
    }

    /**
     * @return array<string,int> Family => ceiling.
     */
    public static function family_caps(): array
    {
        return [
            EvidenceFamily::FREQUENCY      => self::CAP_FREQUENCY,
            EvidenceFamily::PROBING        => self::CAP_PROBING,
            EvidenceFamily::AUTHENTICATION => self::CAP_AUTHENTICATION,
            EvidenceFamily::WAF            => self::CAP_WAF,
        ];
    }

    /**
     * Step for an assessment rank (0..4). Unknown ranks
     * are rejected, never defaulted.
     *
     * @throws \InvalidArgumentException On out-of-range ranks.
     */
    public static function step_for_rank(int $rank): int
    {
        if ($rank === 0 || $rank === 1) {
            return 0;
        }

        if ($rank === 2) {
            return self::STEP_ELEVATED;
        }

        if ($rank === 3) {
            return self::STEP_HIGH;
        }

        if ($rank === 4) {
            return self::STEP_EXTREME;
        }

        throw new \InvalidArgumentException('Reputation rank step is out of range.');
    }

    /**
     * @throws \InvalidArgumentException On out-of-range scores.
     */
    public static function band_for_score(int $score): string
    {
        if ($score < 0 || $score > self::MAX_SCORE) {
            throw new \InvalidArgumentException('Reputation score is out of range.');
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
     * Decay class for elapsed seconds since the last
     * reinforcing update. Negative elapsed (clock skew)
     * reads as fresh: skew never worsens history.
     */
    public static function decay_class(int $elapsed_seconds): string
    {
        if ($elapsed_seconds >= self::WINDOW_SECONDS) {
            return self::DECAY_EXPIRED;
        }

        if ($elapsed_seconds >= self::DECAY_RECENT_SECONDS) {
            return self::DECAY_AGED;
        }

        if ($elapsed_seconds >= self::DECAY_FRESH_SECONDS) {
            return self::DECAY_RECENT;
        }

        return self::DECAY_FRESH;
    }

    /**
     * Linear decay of one family level toward neutral:
     * level * (window - elapsed) / window, floored.
     * Monotone non-increasing in elapsed by construction —
     * time without new evidence can never raise history.
     * At or past the window the level is zero (absolute
     * expiry is enforced by the store read, this is the
     * pure-math backstop).
     *
     * @throws \InvalidArgumentException On negative levels.
     */
    public static function decay_level(int $level, int $elapsed_seconds): int
    {
        if ($level < 0) {
            throw new \InvalidArgumentException('Reputation level cannot be negative.');
        }

        if ($elapsed_seconds < 0) {
            $elapsed_seconds = 0;
        }

        if ($elapsed_seconds >= self::WINDOW_SECONDS) {
            return 0;
        }

        return (int) floor($level * (self::WINDOW_SECONDS - $elapsed_seconds) / self::WINDOW_SECONDS);
    }

    /**
     * Fold current steps into decayed levels with
     * per-family headroom caps: the display/persist rule
     * is identical, so risk assessment and stored updates
     * can never disagree about what "applied" means.
     *
     * @param array<string,int> $decayed Family => decayed level.
     * @param array<string,int> $steps Family => current step.
     * @return array<string,int> Family => folded level.
     */
    public static function fold_levels(array $decayed, array $steps): array
    {
        $caps   = self::family_caps();
        $folded = [];

        foreach ($caps as $family => $cap) {
            $base = isset($decayed[$family]) ? (int) $decayed[$family] : 0;
            $add  = isset($steps[$family]) ? (int) $steps[$family] : 0;

            if ($base < 0) {
                $base = 0;
            }

            if ($add < 0) {
                $add = 0;
            }

            $folded[$family] = $base + $add > $cap ? $cap : $base + $add;
        }

        return $folded;
    }

    /**
     * @return int Sum of family levels, clamped to 0..100.
     * @param array<string,int> $levels Family => level.
     */
    public static function score_levels(array $levels): int
    {
        $total = 0;

        foreach (self::family_caps() as $family => $cap) {
            $value = isset($levels[$family]) ? (int) $levels[$family] : 0;

            if ($value < 0) {
                $value = 0;
            }

            if ($value > $cap) {
                $value = $cap;
            }

            $total += $value;
        }

        return $total > self::MAX_SCORE ? self::MAX_SCORE : $total;
    }

    /**
     * M3-derived authentication corroboration: failures
     * observed in the current window. Same bar as the M7.6
     * classifier (presence of observed failures); a lone
     * failure still classifies nothing by itself here —
     * it contributes one bounded step toward a cap of 20.
     */
    public static function has_auth_failures(AbuseObservation $observation): bool
    {
        $summary = $observation->m3_summary();

        return $summary !== null && $summary['auth_failure_observed'];
    }

    /**
     * M6-derived WAF corroboration: present AND strong
     * (high severity or high confidence). Same bar as the
     * M7.6 classifier; weak observations contribute zero.
     */
    public static function has_strong_waf(AbuseObservation $observation): bool
    {
        $summary = $observation->m6_summary();

        if ($summary === null || !$summary['observation_present']) {
            return false;
        }

        return $summary['highest_severity'] === 'high'
            || $summary['highest_confidence'] === 'high';
    }

    /**
     * Current-window family steps for bounded evidence.
     * The single step table both reputation updates and
     * risk assessment consume, so the two can never
     * diverge about what one window of evidence is worth.
     *
     * Independence (no double counting): exactly one
     * frequency input (the corroborated assessment) feeds
     * FREQUENCY; exactly one structural probing input
     * feeds PROBING; signals never enter (each restates
     * its assessment); the automation classification
     * never enters numerically (its families ARE these
     * inputs — counting both would duplicate every fact).
     *
     * @return array<string,int> Family => step (zeros explicit).
     */
    public static function current_steps(
        ?FrequencyAssessment $frequency,
        ?ProbingAssessment $probing,
        AbuseObservation $observation,
        ExpectedAutomation $trust
    ): array {
        $trusted    = $trust->is_trusted();
        $privileged = $observation->is_privileged();

        $frequency_step = 0;

        if ($frequency !== null) {
            $frequency_step = self::step_for_rank($frequency->rank());

            if ($frequency_step > 0 && $frequency->confidence() === FrequencyAssessment::CONFIDENCE_LOW) {
                $frequency_step = (int) floor($frequency_step / 2);
            }

            if ($frequency_step > 0 && $trusted) {
                $frequency_step = (int) floor($frequency_step / 2);
            }

            if ($frequency_step > 0 && $privileged) {
                $frequency_step = (int) floor($frequency_step / 2);
            }
        }

        $probing_step = 0;

        if ($probing !== null) {
            $probing_step = self::step_for_rank($probing->rank());

            if ($probing_step > 0 && $probing->confidence() === ProbingAssessment::CONFIDENCE_LOW) {
                $probing_step = (int) floor($probing_step / 2);
            }

            if ($probing_step > 0 && $trusted) {
                $probing_step = (int) floor($probing_step / 2);
            }

            if ($probing_step > 0 && $privileged) {
                $probing_step = (int) floor($probing_step / 2);
            }
        }

        $auth_step = 0;

        if (self::has_auth_failures($observation)) {
            $auth_step = self::STEP_AUTH;

            if ($privileged) {
                $auth_step = (int) floor($auth_step / 2);
            }
        }

        $waf_step = 0;

        if (self::has_strong_waf($observation)) {
            $waf_step = self::STEP_WAF;

            if ($privileged) {
                $waf_step = (int) floor($waf_step / 2);
            }
        }

        return [
            EvidenceFamily::FREQUENCY      => $frequency_step,
            EvidenceFamily::PROBING        => $probing_step,
            EvidenceFamily::AUTHENTICATION => $auth_step,
            EvidenceFamily::WAF            => $waf_step,
        ];
    }
}
