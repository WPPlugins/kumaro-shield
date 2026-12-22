<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Pure assessment-to-signal builder (M7.5).
 *
 * Translates probing assessments into bounded AbuseSignal
 * objects for exactly four codes — RESOURCE_ENUMERATION,
 * MISSING_RESOURCE_PROBING, ROUTE_DIVERSITY, and
 * REPETITIVE_REQUEST_PATTERN. EXPECTED and
 * INSUFFICIENT_EVIDENCE emit nothing. At most one signal
 * per code per call: semantically identical signals cannot
 * duplicate (cross-call pacing stays M7.8's job).
 *
 * Emission rules (reason-driven, auditable):
 * - MISSING_RESOURCE_PROBING when missing reasons fired.
 * - RESOURCE_ENUMERATION when multi-signal corroboration or
 *   HIGH-band missing with broad diversity fired.
 * - ROUTE_DIVERSITY when broad-diversity reasons fired.
 * - REPETITIVE_REQUEST_PATTERN when the repetitive reason
 *   fired.
 * Magnitudes are observed counts/popcounts clamped to the
 * M7.2 ceiling — hints, never scores.
 */
final class ProbingSignalBuilder
{
    private function __construct()
    {
    }

    /**
     * @return array<int,AbuseSignal> Zero to four bounded signals.
     */
    public static function from_assessment(ProbingAssessment $assessment, int $timestamp): array
    {
        if ($assessment->state() === ProbingAssessment::EXPECTED
            || $assessment->state() === ProbingAssessment::INSUFFICIENT_EVIDENCE) {
            return [];
        }

        $signals = [];
        $reasons = $assessment->reasons();

        if (self::has_any($reasons, [AbuseSignalReason::MISSING_ELEVATED, AbuseSignalReason::MISSING_HIGH])) {
            $signals[] = self::build(
                AbuseSignalCode::MISSING_RESOURCE_PROBING,
                $assessment,
                $timestamp,
                $assessment->missing()
            );
        }

        if (in_array(AbuseSignalReason::MULTI_SIGNAL, $reasons, true)
            || (in_array(AbuseSignalReason::MISSING_HIGH, $reasons, true)
                && in_array(AbuseSignalReason::DIVERSITY_HIGH, $reasons, true))) {
            $signals[] = self::build(
                AbuseSignalCode::RESOURCE_ENUMERATION,
                $assessment,
                $timestamp,
                $assessment->missing()
            );
        }

        if (in_array(AbuseSignalReason::DIVERSITY_HIGH, $reasons, true)) {
            $signals[] = self::build(
                AbuseSignalCode::ROUTE_DIVERSITY,
                $assessment,
                $timestamp,
                $assessment->diversity()
            );
        }

        if (in_array(AbuseSignalReason::REPETITIVE_MISSING, $reasons, true)) {
            $signals[] = self::build(
                AbuseSignalCode::REPETITIVE_REQUEST,
                $assessment,
                $timestamp,
                $assessment->missing()
            );
        }

        return $signals;
    }

    /**
     * @param array<int,string> $reasons
     * @param array<int,string> $wanted
     */
    private static function has_any(array $reasons, array $wanted): bool
    {
        foreach ($wanted as $code) {
            if (in_array($code, $reasons, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param int $magnitude Bounded strength hint.
     */
    private static function build(string $code, ProbingAssessment $assessment, int $timestamp, int $magnitude): AbuseSignal
    {
        return AbuseSignal::create(
            $code,
            $timestamp,
            $assessment->window(),
            $magnitude > AbuseSignal::MAX_MAGNITUDE ? AbuseSignal::MAX_MAGNITUDE : $magnitude,
            self::map_confidence($assessment->confidence()),
            $assessment->reasons()
        );
    }

    private static function map_confidence(string $confidence): string
    {
        if ($confidence === ProbingAssessment::CONFIDENCE_HIGH) {
            return AbuseSignal::CONFIDENCE_HIGH;
        }

        if ($confidence === ProbingAssessment::CONFIDENCE_MEDIUM) {
            return AbuseSignal::CONFIDENCE_MEDIUM;
        }

        return AbuseSignal::CONFIDENCE_LOW;
    }
}
