<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Pure multi-window corroboration (M7.4).
 *
 * A burst spike means little without sustained context, and
 * sustained volume means little without concentration
 * context — so the two single-window assessments are
 * combined here, deterministically, under one conservative
 * doctrine:
 *
 * - Agreement keeps its level; corroborated EXTREME needs
 *   both windows at HIGH or above.
 * - A lone EXTREME without a HIGH-or-above partner steps
 *   down to HIGH (isolated spike, however tall, is not
 *   sustained behavior).
 * - A lone HIGH with an ELEVATED-or-below partner steps
 *   down to ELEVATED (the §27 canonical case: short burst
 *   elevated plus hourly normal stays unremarkable).
 * - Missing/expired behavior evidence never upgrades: the
 *   burst level stands with reduced confidence and the
 *   corroboration flag off.
 * - Missing evidence never raises a band, anywhere, ever.
 *
 * The output is still an assessment, still authority-free.
 */
final class FrequencyCorroboration
{
    private function __construct()
    {
    }

    /**
     * Combine a burst assessment with an optional behavior
     * assessment from the same actor and bucket lineage.
     */
    public static function combine(
        FrequencyAssessment $burst,
        ?FrequencyAssessment $behavior
    ): FrequencyAssessment {
        if ($behavior === null) {
            return FrequencyAssessment::create(
                $burst->state(),
                $burst->window(),
                $burst->count(),
                $burst->rate_per_minute(),
                self::penalize($burst->confidence()),
                $burst->reasons(),
                false
            );
        }

        $high = $burst->rank() >= $behavior->rank() ? $burst : $behavior;
        $low  = $burst->rank() >= $behavior->rank() ? $behavior : $burst;

        if ($high->rank() === 4 && $low->rank() >= 3) {
            $state = FrequencyAssessment::EXTREME;
        } elseif ($high->rank() === 4) {
            $state = FrequencyAssessment::HIGH;
        } elseif ($high->rank() === 3 && $low->rank() >= 2) {
            $state = FrequencyAssessment::HIGH;
        } elseif ($high->rank() === 3) {
            $state = FrequencyAssessment::ELEVATED;
        } else {
            $state = $high->state();
        }

        $reasons = array_values(array_unique(array_merge($burst->reasons(), $behavior->reasons())));

        if ($state !== FrequencyAssessment::EXPECTED
            && $state !== FrequencyAssessment::INSUFFICIENT_EVIDENCE
            && !in_array(AbuseSignalReason::MULTI_WINDOW, $reasons, true)) {
            array_unshift($reasons, AbuseSignalReason::MULTI_WINDOW);
            $reasons = array_values(array_unique($reasons));

            while (count($reasons) > AbuseSignalReason::MAX_REASONS) {
                array_pop($reasons);
            }
        }

        return FrequencyAssessment::create(
            $state,
            $burst->window(),
            $burst->count(),
            $burst->rate_per_minute(),
            self::combine_confidence($burst->confidence(), $behavior->confidence()),
            $reasons,
            true
        );
    }

    private static function penalize(string $confidence): string
    {
        if ($confidence === FrequencyAssessment::CONFIDENCE_HIGH) {
            return FrequencyAssessment::CONFIDENCE_MEDIUM;
        }

        return FrequencyAssessment::CONFIDENCE_LOW;
    }

    private static function combine_confidence(string $burst_confidence, string $behavior_confidence): string
    {
        $order = [
            FrequencyAssessment::CONFIDENCE_LOW    => 0,
            FrequencyAssessment::CONFIDENCE_MEDIUM => 1,
            FrequencyAssessment::CONFIDENCE_HIGH   => 2,
        ];

        $level = $order[$burst_confidence] < $order[$behavior_confidence]
            ? $order[$burst_confidence]
            : $order[$behavior_confidence];

        $levels = [
            FrequencyAssessment::CONFIDENCE_LOW,
            FrequencyAssessment::CONFIDENCE_MEDIUM,
            FrequencyAssessment::CONFIDENCE_HIGH,
        ];

        return $levels[$level];
    }
}
