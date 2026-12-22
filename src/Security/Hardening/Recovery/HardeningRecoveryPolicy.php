<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Recovery;

use Kumaro\Shield\Security\Hardening\Execution\HardeningBeforeState;

/**
 * Control-specific recovery reconciliation policy (M4.5 reasoning).
 *
 * A narrow, read-only interpreter for one control: it decides
 * whether a persisted before-state can be trusted, whether a
 * desired-state code is known, how the fresh live state compares
 * to each, which future eligibility applies, and whether the
 * control is inherently risky to restore. No mutation surface
 * exists here by design.
 */
interface HardeningRecoveryPolicy
{
    /**
     * Stable control identifier this policy interprets.
     */
    public function control_id(): string;

    /**
     * Compare fresh live state to captured before-state.
     *
     * Exact semantics only: unknown keys, missing keys, extra
     * keys, or unknown values yield null (not interpretable)
     * instead of a guessed boolean. Never coerces types.
     *
     * @return bool|null True on match, false on mismatch, null when uninterpretable.
     */
    public function matches_before(string $current_state_code, HardeningBeforeState $before_state): ?bool;

    /**
     * Compare fresh live state to the desired-state code.
     *
     * @return bool|null True on match, false on mismatch, null when the desired code is unknown.
     */
    public function matches_desired(string $current_state_code, string $desired_state_code): ?bool;

    /**
     * Future recovery eligibility for this control. Never
     * derived from any single journal entry.
     */
    public function eligibility(): HardeningRecoveryEligibility;

    /**
     * Whether the control is inherently risky to restore
     * (configuration-file authority, ambiguous governance,
     * partial signals, or no reliable inverse).
     */
    public function is_unsafe(): bool;
}
