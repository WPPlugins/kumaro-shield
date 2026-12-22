<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationPlan;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationPlanStatus;

/**
 * Plan-to-eligibility resolution (M4.3 safety).
 *
 * Pure function of a plan plus the allowlist. The critical rule
 * lives here: READY alone never yields AUTOMATIC. A READY manual
 * plan resolves to MANUAL_ONLY even when allowlisted — manual
 * strategies are never executed by machinery. AUTOMATIC additionally
 * requires an allowlisted control with a non-manual proposal, a
 * combination no current action type can produce, which is
 * exactly why the production allowlist stays empty.
 */
final class HardeningExecutionEligibilityResolver
{
    public static function resolve(
        HardeningRemediationPlan $plan,
        HardeningAutomaticExecutionPolicy $policy
    ): HardeningExecutionEligibility {
        switch ($plan->status()->value()) {
            case HardeningRemediationPlanStatus::NOT_REQUIRED:
                return HardeningExecutionEligibility::not_required();
            case HardeningRemediationPlanStatus::UNSUPPORTED:
                return HardeningExecutionEligibility::unsupported();
            case HardeningRemediationPlanStatus::BLOCKED:
                return HardeningExecutionEligibility::blocked();
            case HardeningRemediationPlanStatus::INDETERMINATE:
                return HardeningExecutionEligibility::indeterminate();
            default:
                break;
        }

        $action = $plan->action();

        if ($action === null || $action->is_manual()) {
            return HardeningExecutionEligibility::manual_only();
        }

        if (!$policy->may_execute($plan->control()->id())) {
            return HardeningExecutionEligibility::manual_only();
        }

        return HardeningExecutionEligibility::automatic();
    }

    private function __construct()
    {
    }
}
