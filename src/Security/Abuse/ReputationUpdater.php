<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Pure deterministic reputation update (M7.7).
 *
 * previous reputation + elapsed time + new bounded
 * evidence -> next reputation. No store, no clock, no
 * network: the only time inputs are $now and the
 * evidence timestamps the caller passes, so the same
 * inputs always yield the same output.
 *
 * Rules (fixed order):
 * 1. Expired or absent history starts a fresh lifecycle
 *    (no resurrection: first_seen resets to now). Fresh
 *    evidence older than a full window is ignored —
 *    yesterday's evidence never seeds today's row.
 * 2. Backwards time (now before last_update) returns the
 *    undecayed state with no change: skew never raises,
 *    lowers, refreshes, or extends history.
 * 3. Stale evidence (older than the last update, or a
 *    token at/below the last applied token) returns the
 *    decayed view with no change: late data is dropped
 *    (a bounded undercount — the documented
 *    false-negative direction), replay restores nothing.
 * 4. Distinct-window evidence accumulates bounded steps
 *    into decayed levels with per-family headroom caps.
 *    Quiet evidence (all steps zero) returns the decayed
 *    view with no change: harmless traffic performs zero
 *    writes and accelerates nothing, so good-behavior
 *    farming cannot erase history faster than time.
 * 5. Reinforcing writes slide last_update/expiry by one
 *    window from now and record the evidence token.
 *    Expiry still bounds every contribution: without
 *    fresh adverse evidence the row dies on schedule.
 *
 * The returned view is what assessments describe; the
 * changed flag is the ONLY write gate (callers must not
 * write when false — that is the write-amplification
 * contract) and the ONLY risk-fold gate: orchestrators
 * fold steps into combined risk exactly when changed is
 * true, so replayed/stale/skewed evidence can never
 * inflate display after storage refused it.
 */
final class ReputationUpdater
{
    private function __construct()
    {
    }

    /**
     * @return array{state:ReputationState,changed:bool,decayed:array<string,int>,steps:array<string,int>}
     *     state is the decayed-or-reinforced view (for
     *     assessment and, when changed, persistence);
     *     decayed/steps expose the inputs for risk folding.
     * @throws \InvalidArgumentException On out-of-contract input.
     */
    public static function update(?ReputationState $previous, ReputationEvidence $evidence, ActorKey $actor, int $now): array
    {
        AbuseWindow::assert_sane_timestamp($now);

        $steps = $evidence->is_degraded()
            ? self::zero_steps()
            : ReputationModel::current_steps(
                $evidence->frequency(),
                $evidence->probing(),
                $evidence->observation(),
                $evidence->trust()
            );

        if ($previous === null || $previous->is_expired($now)) {
            return self::fresh($actor, $evidence, $steps, $now);
        }

        if ($now < $previous->last_update()) {
            return [
                'state'   => $previous,
                'changed' => false,
                'decayed' => $previous->levels(),
                'steps'   => $steps,
            ];
        }

        $decayed = $previous->decayed_levels($now);

        if ($evidence->evidence_time() < $previous->last_update()
            || $evidence->evidence_token() <= $previous->last_token()) {
            return [
                'state'   => self::view($previous, $decayed),
                'changed' => false,
                'decayed' => $decayed,
                'steps'   => $steps,
            ];
        }

        $adverse = false;

        foreach ($steps as $step) {
            if ($step > 0) {
                $adverse = true;
                break;
            }
        }

        if (!$adverse) {
            return [
                'state'   => self::view($previous, $decayed),
                'changed' => false,
                'decayed' => $decayed,
                'steps'   => $steps,
            ];
        }

        $reinforced = ReputationModel::fold_levels($decayed, $steps);

        return [
            'state'   => ReputationState::create(
                $actor,
                $reinforced,
                $previous->first_seen(),
                $now,
                $now + ReputationModel::WINDOW_SECONDS,
                $evidence->evidence_token(),
                $previous->revision() + 1,
                $previous->is_saturated() || $evidence->is_saturated()
            ),
            'changed' => true,
            'decayed' => $decayed,
            'steps'   => $steps,
        ];
    }

    /**
     * @param array<string,int> $steps Current-window steps.
     * @return array{state:ReputationState,changed:bool,decayed:array<string,int>,steps:array<string,int>}
     */
    private static function fresh(ActorKey $actor, ReputationEvidence $evidence, array $steps, int $now): array
    {
        $stale_seed = $now - $evidence->evidence_time() >= ReputationModel::WINDOW_SECONDS;

        $seeded = $stale_seed ? self::zero_steps() : $steps;

        $adverse = false;

        foreach ($seeded as $step) {
            if ($step > 0) {
                $adverse = true;
                break;
            }
        }

        if (!$adverse) {
            return [
                'state'   => ReputationState::create(
                    $actor,
                    self::zero_steps(),
                    $now,
                    $now,
                    $now + ReputationModel::WINDOW_SECONDS,
                    $evidence->evidence_token()
                ),
                'changed' => false,
                'decayed' => self::zero_steps(),
                'steps'   => $steps,
            ];
        }

        $levels = ReputationModel::fold_levels(self::zero_steps(), $seeded);

        return [
            'state'   => ReputationState::create(
                $actor,
                $levels,
                $now,
                $now,
                $now + ReputationModel::WINDOW_SECONDS,
                $evidence->evidence_token(),
                0,
                $evidence->is_saturated()
            ),
            'changed' => true,
            'decayed' => self::zero_steps(),
            'steps'   => $steps,
        ];
    }

    /**
     * Decayed read-only view: same identity and lifecycle,
     * decayed levels, no persistence meaning. Built at the
     * stored revision so it can never be mistaken for a
     * CAS successor (callers only persist changed states,
     * which advance the revision).
     *
     * @param array<string,int> $decayed
     */
    private static function view(ReputationState $previous, array $decayed): ReputationState
    {
        return ReputationState::create(
            $previous->actor_key(),
            $decayed,
            $previous->first_seen(),
            $previous->last_update(),
            $previous->expiry(),
            $previous->last_token(),
            $previous->revision(),
            $previous->is_saturated()
        );
    }

    /**
     * @return array<string,int> Family => zero.
     */
    private static function zero_steps(): array
    {
        return [
            EvidenceFamily::FREQUENCY      => 0,
            EvidenceFamily::PROBING        => 0,
            EvidenceFamily::AUTHENTICATION => 0,
            EvidenceFamily::WAF            => 0,
        ];
    }
}
