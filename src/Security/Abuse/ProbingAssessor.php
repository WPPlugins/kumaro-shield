<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

use Kumaro\Shield\Security\Firewall\RouteClass;

/**
 * Pure deterministic single-window probing assessor (M7.5).
 *
 * No WordPress, no database, no network, no clock: one
 * ProbingObservation in, one ProbingAssessment out, always
 * the same out for the same in. Decision order is fixed:
 *
 * 1. Degraded store → INSUFFICIENT_EVIDENCE (missing
 *    evidence never raises a band).
 * 2. Saturated tallies → HIGH at most, LOW confidence, no
 *    arithmetic on capped values.
 * 3. Missing count banded against context-scaled ceilings.
 *    Context comes from window composition (homogeneous
 *    windows earn their family's tolerance exactly; mixed
 *    windows get the strict baseline), never from the
 *    current request alone — scaling an aggregate by one
 *    request's context would let call order decide bands.
 * 4. Diversity corroborates: broad missing across families
 *    strengthens; concentrated missing stays capped by the
 *    repetition rule (never EXTREME from hammering one
 *    place — asset storms are loud, not broad).
 * 5. Expected missing (a handful of 404s) stays EXPECTED
 *    whatever the diversity: successful diverse browsing is
 *    legitimate, and low missing is nothing to say.
 *
 * Repetition is derived, not counted: heavy missing
 * concentrated in few families reads as repetitive hammering
 * through the diversity gate (concentrated evidence caps at
 * HIGH — repetition is weaker than discovery, never
 * stronger). No path memory makes this approximation
 * explicit rather than hidden.
 */
final class ProbingAssessor
{
    /**
     * @var array<string,int> Window => base EXPECTED maximum (a
     *     handful of missing outcomes is unremarkable).
     */
    private const EXPECTED_MAX = [
        AbuseWindow::BURST    => 8,
        AbuseWindow::BEHAVIOR => 96,
    ];

    /**
     * @var array<string,int> Window => base ELEVATED maximum.
     */
    private const ELEVATED_MAX = [
        AbuseWindow::BURST    => 40,
        AbuseWindow::BEHAVIOR => 480,
    ];

    /**
     * @var array<string,int> Window => EXTREME anchor (floor =
     *     anchor × factor × EXTREME_MULTIPLE). Only broad
     *     discovery at/above the floor reads EXTREME.
     */
    private const EXTREME_ANCHOR = [
        AbuseWindow::BURST    => 200,
        AbuseWindow::BEHAVIOR => 2400,
    ];

    public const EXTREME_MULTIPLE = 4;

    /**
     * Diversity popcount at/above which discovery counts as
     * broad (6 of 10 closed families with missing outcomes).
     */
    public const BROAD_DIVERSITY = 6;

    /**
     * Diversity popcount at/above which discovery counts as
     * moderate (paired missing still reads ELEVATED).
     */
    public const MODERATE_DIVERSITY = 3;

    private function __construct()
    {
    }

    public static function assess(ProbingObservation $observation): ProbingAssessment
    {
        $window = $observation->window();
        $missing = $observation->missing();

        if ($observation->is_store_degraded()) {
            return ProbingAssessment::create(
                ProbingAssessment::INSUFFICIENT_EVIDENCE,
                $window,
                $missing,
                $observation->diversity(),
                $observation->total(),
                ProbingAssessment::CONFIDENCE_LOW,
                [AbuseSignalReason::DEGRADED_STATE]
            );
        }

        if ($observation->is_saturated()) {
            return ProbingAssessment::create(
                ProbingAssessment::HIGH,
                $window,
                $missing,
                $observation->diversity(),
                $observation->total(),
                ProbingAssessment::CONFIDENCE_LOW,
                [AbuseSignalReason::SATURATED_COUNTER]
            );
        }

        if (!isset(self::EXPECTED_MAX[$window], self::ELEVATED_MAX[$window], self::EXTREME_ANCHOR[$window])) {
            throw new \LogicException('Probing assessor lacks bands for the window.');
        }

        // Context attribution from window composition, not from
        // the current request: a homogeneous window (one family
        // present) earns exactly that family's tolerance, because
        // attribution is certain. Mixed windows get the strict
        // baseline — chattiness cannot be attributed, so none is
        // assumed. An empty bitmap (first sight, merge pending)
        // falls back to the current request. Authentication
        // tolerance still follows the current request as a
        // documented window approximation (auth state moves
        // slowly inside a bucket; the error direction is
        // leniency, never strictness).
        $sole_family = ProbingDiversity::sole_family($observation->bitmap());

        if (is_string($sole_family)) {
            $band_route = $sole_family;
        } elseif ($observation->diversity() === 0) {
            $band_route = $observation->route_family();
        } else {
            $band_route = RouteClass::OTHER;
        }

        $factor       = FrequencyBands::context_factor($band_route, $observation->is_authenticated());
        $expected_max = self::EXPECTED_MAX[$window] * $factor;
        $elevated_max = self::ELEVATED_MAX[$window] * $factor;
        $extreme_at   = self::EXTREME_ANCHOR[$window] * $factor * self::EXTREME_MULTIPLE;
        $diversity    = $observation->diversity();
        $broad        = $diversity >= self::BROAD_DIVERSITY;
        $moderate     = $diversity >= self::MODERATE_DIVERSITY;

        // Contiguous bands; ceilings belong to their band.
        // Repetition (concentrated missing) is expressed by
        // the diversity gate, not separate thresholds: heavy
        // missing across few families caps at HIGH, so asset
        // storms stay loud but never top-band on their own.
        if ($missing <= $expected_max) {
            return self::result($observation, ProbingAssessment::EXPECTED, []);
        }

        if ($missing <= $elevated_max) {
            if ($moderate) {
                return self::result($observation, ProbingAssessment::ELEVATED, [AbuseSignalReason::MISSING_ELEVATED, AbuseSignalReason::DIVERSITY_ELEVATED]);
            }

            return self::result($observation, ProbingAssessment::ELEVATED, [AbuseSignalReason::MISSING_ELEVATED]);
        }

        if ($missing < $extreme_at) {
            if ($broad) {
                return self::result($observation, ProbingAssessment::HIGH, [AbuseSignalReason::MISSING_HIGH, AbuseSignalReason::DIVERSITY_HIGH, AbuseSignalReason::MULTI_SIGNAL]);
            }

            if ($moderate) {
                return self::result($observation, ProbingAssessment::HIGH, [AbuseSignalReason::MISSING_HIGH]);
            }

            return self::result($observation, ProbingAssessment::HIGH, [AbuseSignalReason::REPETITIVE_MISSING]);
        }

        if ($broad) {
            return self::result($observation, ProbingAssessment::EXTREME, [AbuseSignalReason::MISSING_HIGH, AbuseSignalReason::DIVERSITY_HIGH, AbuseSignalReason::MULTI_SIGNAL]);
        }

        if ($moderate) {
            return self::result($observation, ProbingAssessment::HIGH, [AbuseSignalReason::MISSING_HIGH]);
        }

        return self::result($observation, ProbingAssessment::HIGH, [AbuseSignalReason::REPETITIVE_MISSING]);
    }

    /**
     * Shared constructor: confidence from corroboration depth
     * and maturity, partial-window reason on early buckets.
     *
     * @param array<int,string> $reasons
     */
    private static function result(ProbingObservation $observation, string $state, array $reasons): ProbingAssessment
    {
        $early = $observation->elapsed_seconds() < FrequencyBands::EARLY_BUCKET_SECONDS;

        if ($early && $state !== ProbingAssessment::EXPECTED && $state !== ProbingAssessment::INSUFFICIENT_EVIDENCE) {
            $reasons[] = AbuseSignalReason::PARTIAL_WINDOW;
        }

        $dimensions = 0;

        foreach ([AbuseSignalReason::MISSING_ELEVATED, AbuseSignalReason::MISSING_HIGH] as $missing_reason) {
            if (in_array($missing_reason, $reasons, true)) {
                $dimensions++;
                break;
            }
        }

        foreach ([AbuseSignalReason::DIVERSITY_ELEVATED, AbuseSignalReason::DIVERSITY_HIGH] as $diversity_reason) {
            if (in_array($diversity_reason, $reasons, true)) {
                $dimensions++;
                break;
            }
        }

        if (in_array(AbuseSignalReason::REPETITIVE_MISSING, $reasons, true)) {
            $dimensions++;
        }

        $duration = AbuseWindow::duration($observation->window());
        $mature   = $observation->elapsed_seconds() * 100 >= $duration * FrequencyBands::MATURE_BUCKET_PERCENT;

        if ($state === ProbingAssessment::EXPECTED || $state === ProbingAssessment::INSUFFICIENT_EVIDENCE) {
            $confidence = $early ? ProbingAssessment::CONFIDENCE_LOW : ProbingAssessment::CONFIDENCE_MEDIUM;
        } elseif ($early) {
            $confidence = ProbingAssessment::CONFIDENCE_LOW;
        } elseif ($dimensions >= 2 && $mature) {
            $confidence = ProbingAssessment::CONFIDENCE_HIGH;
        } elseif ($dimensions >= 2) {
            $confidence = ProbingAssessment::CONFIDENCE_MEDIUM;
        } else {
            $confidence = ProbingAssessment::CONFIDENCE_LOW;
        }

        // Diversity-only evidence without corroborating
        // missing stays capped: shared users inflate popcount
        // together, so lone diversity never reads confident.
        if ($dimensions === 1 && in_array(AbuseSignalReason::DIVERSITY_ELEVATED, $reasons, true)) {
            $confidence = ProbingAssessment::CONFIDENCE_LOW;
        }

        return ProbingAssessment::create(
            $state,
            $observation->window(),
            $observation->missing(),
            $observation->diversity(),
            $observation->total(),
            $confidence,
            $reasons
        );
    }
}
