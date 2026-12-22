<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Pure assessment-to-signal builder (M7.4).
 *
 * Translates corroborated assessments into bounded AbuseSignal
 * objects for exactly two codes — REQUEST_FREQUENCY (behavior
 * window) and BURST_ACTIVITY (burst window). EXPECTED and
 * INSUFFICIENT_EVIDENCE emit nothing: quiet stays quiet, and
 * degraded evidence never manufactures signals. At most one
 * signal per code per call, so semantically identical signals
 * cannot duplicate (cross-call emission pacing is M7.8's job,
 * not this builder's).
 *
 * Magnitude is the observed count clamped to the M7.2 signal
 * ceiling — a bounded strength hint, never a score, never
 * authority.
 */
final class FrequencySignalBuilder
{
    private function __construct()
    {
    }

    /**
     * @return array<int,AbuseSignal> Zero or one bounded signal.
     *     (Burst and behavior assessments convert in separate
     *     calls, so a corroborated pair yields at most one
     *     signal per code — no duplicates by construction.)
     */
    public static function from_assessment(FrequencyAssessment $assessment, int $timestamp): array
    {
        if ($assessment->state() === FrequencyAssessment::EXPECTED
            || $assessment->state() === FrequencyAssessment::INSUFFICIENT_EVIDENCE) {
            return [];
        }

        $code = $assessment->window() === AbuseWindow::BURST
            ? AbuseSignalCode::BURST_ACTIVITY
            : AbuseSignalCode::REQUEST_FREQUENCY;

        $magnitude = $assessment->count() > AbuseSignal::MAX_MAGNITUDE
            ? AbuseSignal::MAX_MAGNITUDE
            : $assessment->count();

        return [
            AbuseSignal::create(
                $code,
                $timestamp,
                $assessment->window(),
                $magnitude,
                self::map_confidence($assessment->confidence()),
                $assessment->reasons()
            ),
        ];
    }

    private static function map_confidence(string $confidence): string
    {
        if ($confidence === FrequencyAssessment::CONFIDENCE_HIGH) {
            return AbuseSignal::CONFIDENCE_HIGH;
        }

        if ($confidence === FrequencyAssessment::CONFIDENCE_MEDIUM) {
            return AbuseSignal::CONFIDENCE_MEDIUM;
        }

        return AbuseSignal::CONFIDENCE_LOW;
    }
}
