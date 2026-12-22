<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;

/**
 * Authenticated XML-RPC methods planner (M4.2 planning, M4.9
 * pilot, M4.9A semantic correction).
 *
 * The single automatically executable proposal: disabling the
 * authenticated methods persists through a dedicated stored
 * setting owned by Kumaro Shield plus the documented filter,
 * the previous flag is captured exactly for rollback, and
 * fresh inspection observes the same filter signal the change
 * writes. Impact and reversibility stay explicit — disabling
 * can affect clients that rely on authenticated methods — and
 * the scope stays bounded: pingbacks and other
 * unauthenticated/custom methods are outside this control.
 */
final class XmlRpcRemediationPlanner extends BaseHardeningRemediationPlanner
{
    protected function plan_non_compliant(HardeningAssessment $assessment): HardeningRemediationPlan
    {
        if ($assessment->desired_state() === self::DESIRED_UNKNOWN) {
            return $this->unsupported_plan(
                $assessment,
                'The desired state is not known, so no automatic change is defined for authenticated XML-RPC methods.'
            );
        }

        return $this->automatic_ready_plan(
            $assessment,
            'Authenticated XML-RPC methods filter state',
            'Disable authenticated XML-RPC methods through the stored Kumaro Shield setting.',
            HardeningRemediationImpact::MEDIUM,
            HardeningRemediationReversibility::REVERSIBLE,
            [
                HardeningRollbackRequirement::create(
                    'Kumaro Shield authenticated XML-RPC option',
                    HardeningRollbackRequirement::PREVIOUS_OPTION_VALUE,
                    'The stored disabling flag, read before any future change.'
                ),
                HardeningRollbackRequirement::create(
                    'xmlrpc_enabled filter',
                    HardeningRollbackRequirement::PREVIOUS_FILTER_STATE,
                    'Whether authenticated methods were already disabled, read before any future change.'
                ),
            ],
            'Kumaro Shield will disable XML-RPC methods that require authentication using the xmlrpc_enabled filter. Pingbacks and other unauthenticated methods are outside this control.'
        );
    }
}
