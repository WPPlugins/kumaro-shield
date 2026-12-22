<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;

/**
 * Application Password authentication planner (M4.12 second
 * automatic control).
 *
 * The second automatically executable proposal: making
 * Application Password authentication unavailable persists
 * through a dedicated stored setting owned by Kumaro Shield
 * plus the documented availability filter, the previous flag
 * is captured exactly for rollback, and fresh inspection
 * observes the same filter signal the change writes. Impact
 * and reversibility stay explicit — integrations relying on
 * Application Password credentials may stop authenticating —
 * while scope stays bounded: existing credentials are
 * preserved, normal password login is unaffected, and
 * credential discovery itself never belongs to the plan.
 */
final class ApplicationPasswordsRemediationPlanner extends BaseHardeningRemediationPlanner
{
    protected function plan_non_compliant(HardeningAssessment $assessment): HardeningRemediationPlan
    {
        if ($assessment->desired_state() === self::DESIRED_UNKNOWN) {
            return $this->unsupported_plan(
                $assessment,
                'The desired state is not known, so no automatic change is defined for Application Password authentication.'
            );
        }

        return $this->automatic_ready_plan(
            $assessment,
            'Application Password authentication availability',
            'Make Application Password authentication unavailable through the stored Kumaro Shield setting.',
            HardeningRemediationImpact::MEDIUM,
            HardeningRemediationReversibility::REVERSIBLE,
            [
                HardeningRollbackRequirement::create(
                    'Kumaro Shield Application Password option',
                    HardeningRollbackRequirement::PREVIOUS_OPTION_VALUE,
                    'The stored disabling flag, read before any future change.'
                ),
                HardeningRollbackRequirement::create(
                    'wp_is_application_passwords_available filter',
                    HardeningRollbackRequirement::PREVIOUS_FILTER_STATE,
                    'Whether Application Password authentication was already unavailable, read before any future change.'
                ),
            ],
            'Kumaro Shield will make Application Password authentication unavailable via the wp_is_application_passwords_available filter. Credentials are preserved; normal login is unaffected.'
        );
    }
}
