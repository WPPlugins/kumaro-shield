<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;

/**
 * Debug-display remediation planner (M4.2 planning).
 *
 * On-screen debug output is governed by configuration-file
 * constants, so automated remediation is deliberately manual:
 * the planner explains what an administrator would change
 * without touching any file.
 */
final class DebugDisplayRemediationPlanner extends BaseHardeningRemediationPlanner
{
    protected function plan_non_compliant(HardeningAssessment $assessment): HardeningRemediationPlan
    {
        $manual = HardeningManualAction::create(
            'Turn off on-screen debug output',
            'Open the file wp-config.php in a text editor. Set the WP_DEBUG_DISPLAY constant to false above the line that says stop editing. Save the file, then reload the site. This text describes a manual change only. Nothing is changed automatically.',
            'Reassess this control on the Kumaro Shield page. Public pages no longer show debug output. To reverse the change, remove the constant line again.'
        );

        $rollback = [
            HardeningRollbackRequirement::create(
                'WP_DEBUG_DISPLAY constant',
                HardeningRollbackRequirement::PREVIOUS_CONSTANT_STATE,
                'Whether the display constant is defined and its current value, read before any future change.'
            ),
        ];

        if ($assessment->desired_state() === self::DESIRED_UNKNOWN) {
            return $this->blocked_manual_plan(
                $assessment,
                $manual,
                'WP_DEBUG_DISPLAY constant',
                'Turn off on-screen debug output while keeping diagnosis possible.',
                HardeningRemediationImpact::LOW,
                HardeningRemediationReversibility::MANUAL_ROLLBACK,
                $rollback
            );
        }

        return $this->manual_ready_plan(
            $assessment,
            $manual,
            'WP_DEBUG_DISPLAY constant',
            'Turn off on-screen debug output while keeping diagnosis possible.',
            HardeningRemediationImpact::LOW,
            HardeningRemediationReversibility::MANUAL_ROLLBACK,
            $rollback,
            'On-screen debug output can be turned off by an administrator in wp-config.php. Execution is not enabled in this version.'
        );
    }
}
