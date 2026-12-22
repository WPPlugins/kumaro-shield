<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Pure deterministic single-window frequency assessor (M7.4).
 *
 * No WordPress, no database, no network, no clock: the only
 * input is a FrequencyObservation, and the same observation
 * always yields the same assessment. Decision order is fixed
 * and conservative:
 *
 * 1. Degraded store → INSUFFICIENT_EVIDENCE (missing
 *    evidence never raises a band).
 * 2. Saturated counter → HIGH, LOW confidence, no arithmetic
 *    on the capped value (exact pace unknowable; HIGH asks
 *    for corroboration, EXTREME is withheld).
 * 3. Count banding against the context-scaled ceilings.
 * 4. Early-bucket rule: below EARLY_BUCKET_SECONDS only an
 *    already-exceeded HIGH ceiling may report early (fast
 *    burn); anything else reports its count band with the
 *    partial-window reason and reduced confidence. Zero
 *    elapsed never divides — the count-only path handles it.
 *
 * Confidence: LOW for early buckets, saturated counts, and
 * thin evidence (< 5 requests); HIGH only for mature buckets
 * (≥80% observed) at ELEVATED or above; MEDIUM otherwise.
 * Projections are recorded by the observation for
 * explainability but never decide — thin-sample pace
 * estimates are unstable, and M7.4 prefers observed counts.
 */
final class FrequencyAssessor
{
    /**
     * Thin-evidence floor: fewer requests than this can only
     * ever be EXPECTED, whatever the pace math suggests.
     */
    public const MIN_EVIDENCE_COUNT = 5;

    private function __construct()
    {
    }

    public static function assess(FrequencyObservation $observation): FrequencyAssessment
    {
        $window = $observation->window();
        $count  = $observation->count();

        if ($observation->is_store_degraded()) {
            return FrequencyAssessment::create(
                FrequencyAssessment::INSUFFICIENT_EVIDENCE,
                $window,
                $count,
                $observation->rate_per_minute(),
                FrequencyAssessment::CONFIDENCE_LOW,
                [AbuseSignalReason::PARTIAL_WINDOW]
            );
        }

        if ($observation->is_saturated() || $count >= AbuseCounter::MAX_VALUE) {
            return FrequencyAssessment::create(
                FrequencyAssessment::HIGH,
                $window,
                $count,
                null,
                FrequencyAssessment::CONFIDENCE_LOW,
                [AbuseSignalReason::SATURATED_COUNTER]
            );
        }

        $bands    = FrequencyBands::bands($window, $observation->route_family(), $observation->is_authenticated());
        $is_burst = $window === AbuseWindow::BURST;

        // Contiguous bands; every ceiling belongs to its own
        // band (exact hits never tip upward). HIGH spans
        // (elevated, extreme); the high anchor only sets the
        // EXTREME floor via EXTREME_MULTIPLE.
        if ($count >= $bands['extreme']) {
            $state   = FrequencyAssessment::EXTREME;
            $reasons = [$is_burst ? AbuseSignalReason::BURST_HIGH : AbuseSignalReason::FREQUENCY_HIGH];
        } elseif ($count > $bands['elevated']) {
            $state   = FrequencyAssessment::HIGH;
            $reasons = [$is_burst ? AbuseSignalReason::BURST_HIGH : AbuseSignalReason::FREQUENCY_HIGH];
        } elseif ($count > $bands['expected']) {
            $state   = FrequencyAssessment::ELEVATED;
            $reasons = [$is_burst ? AbuseSignalReason::BURST_ELEVATED : AbuseSignalReason::FREQUENCY_ELEVATED];
        } else {
            $state   = FrequencyAssessment::EXPECTED;
            $reasons = [];
        }

        $early = $observation->elapsed_seconds() < FrequencyBands::EARLY_BUCKET_SECONDS;

        if ($early && ($state === FrequencyAssessment::HIGH || $state === FrequencyAssessment::EXTREME)) {
            $reasons[]   = AbuseSignalReason::PARTIAL_WINDOW;
            $confidence  = FrequencyAssessment::CONFIDENCE_MEDIUM;
        } elseif ($early || $count < self::MIN_EVIDENCE_COUNT) {
            if ($state !== FrequencyAssessment::EXPECTED) {
                $state = FrequencyAssessment::EXPECTED;
            }

            if ($early) {
                $reasons[] = AbuseSignalReason::PARTIAL_WINDOW;
            }

            $confidence = FrequencyAssessment::CONFIDENCE_LOW;
        } else {
            $confidence = self::mature_confidence($observation, $state);
        }

        return FrequencyAssessment::create(
            $state,
            $window,
            $count,
            $observation->rate_per_minute(),
            $confidence,
            $reasons
        );
    }

    private static function mature_confidence(FrequencyObservation $observation, string $state): string
    {
        $duration = AbuseWindow::duration($observation->window());

        $mature = $observation->elapsed_seconds() * 100 >= $duration * FrequencyBands::MATURE_BUCKET_PERCENT;

        if ($mature && ($state === FrequencyAssessment::ELEVATED
            || $state === FrequencyAssessment::HIGH
            || $state === FrequencyAssessment::EXTREME)) {
            return FrequencyAssessment::CONFIDENCE_HIGH;
        }

        return FrequencyAssessment::CONFIDENCE_MEDIUM;
    }
}
