<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;

/**
 * Generic login failure messages planner (M4.15 third
 * automatic control).
 *
 * The third automatically executable proposal: showing one
 * fixed generic message for failed logins persists through a
 * dedicated stored setting owned by Kumaro Shield plus the
 * documented login_errors filter, the previous flag is
 * captured exactly for rollback, and fresh inspection
 * observes the same filter signal the change writes. Impact
 * stays explicit and low — only the presentation of the
 * standard login failure message changes — while scope stays
 * bounded: authentication decisions, password resets, and
 * custom login systems are outside this control.
 */
final class LoginErrorDisclosureRemediationPlanner extends BaseHardeningRemediationPlanner
{
    protected function plan_non_compliant(HardeningAssessment $assessment): HardeningRemediationPlan
    {
        if ($assessment->desired_state() === self::DESIRED_UNKNOWN) {
            return $this->unsupported_plan(
                $assessment,
                'The desired state is not known, so no automatic change is defined for login error messages.'
            );
        }

        return $this->automatic_ready_plan(
            $assessment,
            'Standard login failure message',
            'Show one fixed generic message for failed logins through the stored Kumaro Shield setting.',
            HardeningRemediationImpact::LOW,
            HardeningRemediationReversibility::REVERSIBLE,
            [
                HardeningRollbackRequirement::create(
                    'Kumaro Shield generic login message option',
                    HardeningRollbackRequirement::PREVIOUS_OPTION_VALUE,
                    'The stored generic-message flag, read before any future change.'
                ),
                HardeningRollbackRequirement::create(
                    'wp_login_errors filter',
                    HardeningRollbackRequirement::PREVIOUS_FILTER_STATE,
                    'Whether login failures already showed a generic message, read before any future change.'
                ),
            ],
            'Kumaro Shield will show one fixed generic message for failed logins using the login-branch error filter. Successful logins are unaffected.'
        );
    }
}
