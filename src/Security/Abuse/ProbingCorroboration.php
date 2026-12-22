<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Pure probing corroboration (M7.5).
 *
 * Two combination steps, both conservative:
 *
 * 1. Window combination mirrors the frequency doctrine:
 *    agreement keeps its level; a lone EXTREME without a
 *    HIGH-or-above partner steps down to HIGH; a lone HIGH
 *    with an ELEVATED-or-below partner steps down to
 *    ELEVATED; missing partners never upgrade (confidence
 *    penalized instead).
 * 2. Frequency strengthening reuses a bounded M7.4
 *    assessment the caller supplies — never recomputed
 *    here, so no second frequency model can drift. It may
 *    lift a structurally ELEVATED-or-above result by one
 *    step (capped at EXTREME) when frequency itself reads
 *    HIGH or above. Structural EXPECTED stays EXPECTED:
 *    pace alone never manufactures probing evidence.
 */
final class ProbingCorroboration
{
    private function __construct()
    {
    }

    /**
     * @param FrequencyAssessment|null $burst_frequency Optional
     *     M7.4 burst assessment for the same actor/bucket.
     * @param FrequencyAssessment|null $behavior_frequency Optional
     *     M7.4 behavior assessment for the same actor/bucket.
     */
    public static function combine(
        ProbingAssessment $burst,
        ?ProbingAssessment $behavior,
        ?FrequencyAssessment $burst_frequency = null,
        ?FrequencyAssessment $behavior_frequency = null
    ): ProbingAssessment {
        if ($behavior === null) {
            $structural = self::with_reasons(
                $burst,
                $burst->reasons(),
                self::penalize($burst->confidence()),
                false
            );
        } else {
            $structural = self::combine_windows($burst, $behavior);
        }

        return self::apply_frequency($structural, $burst_frequency, $behavior_frequency);
    }

    private static function combine_windows(ProbingAssessment $burst, ProbingAssessment $behavior): ProbingAssessment
    {
        $high = $burst->rank() >= $behavior->rank() ? $burst : $behavior;
        $low  = $burst->rank() >= $behavior->rank() ? $behavior : $burst;

        if ($high->rank() === 4 && $low->rank() >= 3) {
            $state = ProbingAssessment::EXTREME;
        } elseif ($high->rank() === 4) {
            $state = ProbingAssessment::HIGH;
        } elseif ($high->rank() === 3 && $low->rank() >= 2) {
            $state = ProbingAssessment::HIGH;
        } elseif ($high->rank() === 3) {
            $state = ProbingAssessment::ELEVATED;
        } else {
            $state = $high->state();
        }

        $reasons = array_values(array_unique(array_merge($burst->reasons(), $behavior->reasons())));

        if ($state !== ProbingAssessment::EXPECTED
            && $state !== ProbingAssessment::INSUFFICIENT_EVIDENCE
            && !in_array(AbuseSignalReason::MULTI_SIGNAL, $reasons, true)) {
            array_unshift($reasons, AbuseSignalReason::MULTI_SIGNAL);
            $reasons = array_values(array_unique($reasons));

            while (count($reasons) > AbuseSignalReason::MAX_REASONS) {
                array_pop($reasons);
            }
        }

        return ProbingAssessment::create(
            $state,
            $burst->window(),
            $burst->missing(),
            $burst->diversity(),
            $burst->total(),
            self::combine_confidence($burst->confidence(), $behavior->confidence()),
            $reasons,
            true,
            false
        );
    }

    private static function apply_frequency(
        ProbingAssessment $structural,
        ?FrequencyAssessment $burst_frequency,
        ?FrequencyAssessment $behavior_frequency
    ): ProbingAssessment {
        $fast = null;

        foreach ([$burst_frequency, $behavior_frequency] as $candidate) {
            if ($candidate === null) {
                continue;
            }

            if ($fast === null || $candidate->rank() > $fast->rank()) {
                $fast = $candidate;
            }
        }

        if ($fast === null
            || $structural->rank() < 2
            || $fast->rank() < 3) {
            return $structural;
        }

        $lifted = [
            ProbingAssessment::ELEVATED => ProbingAssessment::HIGH,
            ProbingAssessment::HIGH    => ProbingAssessment::EXTREME,
        ];

        $state = isset($lifted[$structural->state()]) ? $lifted[$structural->state()] : $structural->state();

        return self::with_reasons(
            $structural,
            $structural->reasons(),
            $structural->confidence(),
            $structural->is_corroborated(),
            $state,
            true
        );
    }

    /**
     * @param array<int,string> $reasons
     */
    private static function with_reasons(
        ProbingAssessment $base,
        array $reasons,
        string $confidence,
        bool $corroborated,
        ?string $state = null,
        bool $frequency_boosted = false
    ): ProbingAssessment {
        return ProbingAssessment::create(
            $state === null ? $base->state() : $state,
            $base->window(),
            $base->missing(),
            $base->diversity(),
            $base->total(),
            $confidence,
            $reasons,
            $corroborated,
            $frequency_boosted || $base->is_frequency_boosted()
        );
    }

    private static function penalize(string $confidence): string
    {
        if ($confidence === ProbingAssessment::CONFIDENCE_HIGH) {
            return ProbingAssessment::CONFIDENCE_MEDIUM;
        }

        return ProbingAssessment::CONFIDENCE_LOW;
    }

    private static function combine_confidence(string $first, string $second): string
    {
        $order = [
            ProbingAssessment::CONFIDENCE_LOW    => 0,
            ProbingAssessment::CONFIDENCE_MEDIUM => 1,
            ProbingAssessment::CONFIDENCE_HIGH   => 2,
        ];

        $level = $order[$first] < $order[$second] ? $order[$first] : $order[$second];

        $levels = [
            ProbingAssessment::CONFIDENCE_LOW,
            ProbingAssessment::CONFIDENCE_MEDIUM,
            ProbingAssessment::CONFIDENCE_HIGH,
        ];

        return $levels[$level];
    }
}
