<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;

/**
 * Remediation-planning orchestration (M4.2 planning).
 *
 * Receives assessments, finds the registered planner per
 * control, and returns one typed ephemeral plan per
 * assessment, in input order. No mutation, no persistence, no
 * event dispatch, no audit records, no nonce handling, no
 * rollback execution — planning is a pure read of metadata.
 *
 * Failure isolation mirrors assessment: one failing planner
 * degrades only its own control to an indeterminate plan, and
 * controls without a planner get a deterministic indeterminate
 * plan instead of being skipped silently.
 */
final class HardeningRemediationPlanningService
{
    /**
     * @var HardeningRemediationPlannerRegistry
     */
    private $registry;

    public function __construct(HardeningRemediationPlannerRegistry $registry)
    {
        $this->registry = $registry;
    }

    /**
     * Plan one assessment.
     */
    public function plan(HardeningAssessment $assessment): HardeningRemediationPlan
    {
        $planner = $this->registry->get($assessment->control()->id());

        if ($planner === null) {
            return $this->missing_planner_plan($assessment);
        }

        try {
            return $planner->plan($assessment);
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: remediation planning could not be completed.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); planning degrades to an indeterminate plan, never a guessed proposal.

            return HardeningRemediationPlan::create(
                $assessment->control(),
                $assessment,
                HardeningRemediationPlanStatus::indeterminate(),
                HardeningRemediationCapability::unsupported(),
                null,
                [],
                HardeningRemediationImpact::LOW,
                HardeningRemediationReversibility::UNKNOWN,
                [],
                true,
                'This plan could not be completed safely.'
            );
        }
    }

    /**
     * Plan every given assessment, preserving input order.
     *
     * @param array<mixed> $assessments Assessment instances to plan.
     * @return HardeningRemediationPlan[]
     *
     * @throws \InvalidArgumentException When a non-assessment entry is given.
     */
    public function plan_all(array $assessments): array
    {
        $plans = [];

        foreach ($assessments as $assessment) {
            if (!$assessment instanceof HardeningAssessment) {
                throw new \InvalidArgumentException(
                    'Remediation planning entries must be HardeningAssessment instances.'
                );
            }

            $plans[] = $this->plan($assessment);
        }

        return $plans;
    }

    private function missing_planner_plan(HardeningAssessment $assessment): HardeningRemediationPlan
    {
        return HardeningRemediationPlan::create(
            $assessment->control(),
            $assessment,
            HardeningRemediationPlanStatus::indeterminate(),
            HardeningRemediationCapability::unsupported(),
            null,
            [],
            HardeningRemediationImpact::LOW,
            HardeningRemediationReversibility::UNKNOWN,
            [],
            true,
            'No remediation planner is registered for this control.'
        );
    }
}
