<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;

/**
 * File-editing remediation planner (M4.2 planning).
 *
 * The lock constant normally lives in the configuration file, so
 * automated remediation is deliberately manual: the planner
 * explains what an administrator would change without touching
 * the file. No option value can replace the constant, and none
 * is proposed.
 */
final class FileEditingRemediationPlanner extends BaseHardeningRemediationPlanner
{
    protected function plan_non_compliant(HardeningAssessment $assessment): HardeningRemediationPlan
    {
        $manual = HardeningManualAction::create(
            'Disable the WordPress file editor',
            'Open the file wp-config.php in a text editor. Set the DISALLOW_FILE_EDIT constant to true above the line that says stop editing. Save the file, then reload any administration page. This text describes a manual change only. Nothing is changed automatically.',
            'Reassess this control on the Kumaro Shield page. The Theme File Editor and Plugin File Editor entries are no longer listed. To reverse the change, remove the constant line again.'
        );

        $rollback = [
            HardeningRollbackRequirement::create(
                'DISALLOW_FILE_EDIT constant',
                HardeningRollbackRequirement::PREVIOUS_CONSTANT_STATE,
                'Whether the lock constant is defined and its current value, read before any future change.'
            ),
        ];

        if ($assessment->desired_state() === self::DESIRED_UNKNOWN) {
            return $this->blocked_manual_plan(
                $assessment,
                $manual,
                'DISALLOW_FILE_EDIT constant',
                'Set the file-edit lock so the built-in file editor is unavailable.',
                HardeningRemediationImpact::MEDIUM,
                HardeningRemediationReversibility::MANUAL_ROLLBACK,
                $rollback
            );
        }

        return $this->manual_ready_plan(
            $assessment,
            $manual,
            'DISALLOW_FILE_EDIT constant',
            'Set the file-edit lock so the built-in file editor is unavailable.',
            HardeningRemediationImpact::MEDIUM,
            HardeningRemediationReversibility::MANUAL_ROLLBACK,
            $rollback,
            'File editing can be disabled by an administrator in wp-config.php. Execution is not enabled in this version.'
        );
    }
}
