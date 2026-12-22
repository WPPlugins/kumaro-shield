<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;

/**
 * Environment-type remediation planner (M4.2 planning).
 *
 * Honestly unsupported: a non-production type is usually
 * intentional for its host, so automatically changing it would
 * be wrong as often as it is right. No change is defined.
 */
final class EnvironmentTypeRemediationPlanner extends BaseHardeningRemediationPlanner
{
    protected function plan_non_compliant(HardeningAssessment $assessment): HardeningRemediationPlan
    {
        return $this->unsupported_plan(
            $assessment,
            'The environment type is usually intentional for its host. No safe change is defined.'
        );
    }
}
