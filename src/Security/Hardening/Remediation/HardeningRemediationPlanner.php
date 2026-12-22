<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;

/**
 * Per-control remediation planner boundary (M4.2 planning).
 *
 * Pure assessment-to-plan translation for one hardening control.
 * Planners never mutate, persist, dispatch events, or touch
 * WordPress — they need nothing but the assessment they are
 * given. There is deliberately no execution method on this
 * interface; a structural test pins that down.
 */
interface HardeningRemediationPlanner
{
    /**
     * Identifier of the control this planner plans for.
     */
    public function control_id(): string;

    /**
     * Plan one assessment. Throws only on programmer error (an
     * assessment for another control); unreadable state becomes
     * an indeterminate plan, never an exception.
     *
     * @throws \InvalidArgumentException When the assessment belongs to another control.
     */
    public function plan(HardeningAssessment $assessment): HardeningRemediationPlan;
}
