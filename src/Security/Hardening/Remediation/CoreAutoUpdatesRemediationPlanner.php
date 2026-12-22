<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;

/**
 * Core automatic-updates remediation planner (M4.2 planning).
 *
 * Honestly unsupported: the effective state may be governed by
 * constants, filters, or server policy depending on the site, and
 * no single safe strategy can be represented without risking a
 * blind option write. Better no proposal than an unsafe one.
 */
final class CoreAutoUpdatesRemediationPlanner extends BaseHardeningRemediationPlanner
{
    protected function plan_non_compliant(HardeningAssessment $assessment): HardeningRemediationPlan
    {
        return $this->unsupported_plan(
            $assessment,
            'No safe automated change is defined for automatic-update settings, which may be governed by constants, filters, or server policy.'
        );
    }
}
