<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;
use Kumaro\Shield\Security\Hardening\HardeningControl;

/**
 * Shared planner plumbing (M4.2 planning).
 *
 * Owns the assessment-to-plan rules centrally so concrete
 * planners implement only their non-compliant strategy:
 * compliant assessments always yield not-required plans,
 * unsupported assessments yield unsupported plans, and
 * indeterminate assessments yield indeterminate plans. Ready
 * plans can never arise from indeterminate input by
 * construction. Builders keep proposals small, bounded, and
 * free of executable content.
 */
abstract class BaseHardeningRemediationPlanner implements HardeningRemediationPlanner
{
    /**
     * Sentinel desired state meaning the policy entry is missing.
     * Mirrors the assessment service fallback.
     */
    public const DESIRED_UNKNOWN = 'unknown';

    /**
     * @var HardeningControl
     */
    private $control;

    public function __construct(HardeningControl $control)
    {
        $this->control = $control;
    }

    public function control_id(): string
    {
        return $this->control->id();
    }

    /**
     * @throws \InvalidArgumentException When the assessment belongs to another control.
     */
    final public function plan(HardeningAssessment $assessment): HardeningRemediationPlan
    {
        if ($assessment->control()->id() !== $this->control->id()) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Remediation planner for "%s" cannot plan assessment for "%s".',
                    $this->control->id(), // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identity; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    $assessment->control()->id() // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        switch ($assessment->status()->value()) {
            case 'compliant':
                return $this->not_required_plan($assessment);
            case 'unsupported':
                return $this->unsupported_plan(
                    $assessment,
                    'The control does not apply in this environment, so no remediation is defined.'
                );
            case 'indeterminate':
                return $this->indeterminate_plan($assessment);
            default:
                return $this->plan_non_compliant($assessment);
        }
    }

    /**
     * Strategy for a non-compliant assessment of this control:
     * a manual proposal, an unsupported verdict, or a blocked
     * proposal when the desired state is unknown.
     */
    abstract protected function plan_non_compliant(HardeningAssessment $assessment): HardeningRemediationPlan;

    final protected function control(): HardeningControl
    {
        return $this->control;
    }

    final protected function satisfied_precondition(string $code, string $description): HardeningPrecondition
    {
        return HardeningPrecondition::create($code, $description, true);
    }

    final protected function failed_precondition(string $code, string $description): HardeningPrecondition
    {
        return HardeningPrecondition::create($code, $description, false);
    }

    /**
     * Standard satisfied preconditions for a complete manual
     * proposal, including the reinspection obligation a future
     * executor must honor before changing anything.
     *
     * @return HardeningPrecondition[]
     */
    final protected function manual_preconditions(): array
    {
        return [
            $this->satisfied_precondition(
                HardeningPrecondition::ASSESSMENT_IS_NON_COMPLIANT,
                'The latest assessment reports this control as non-compliant.'
            ),
            $this->satisfied_precondition(
                HardeningPrecondition::TARGET_STATE_IS_KNOWN,
                'The desired state is known from policy.'
            ),
            $this->satisfied_precondition(
                HardeningPrecondition::ROLLBACK_STATE_CAN_BE_CAPTURED,
                'The current value can be read before any future change.'
            ),
            $this->satisfied_precondition(
                HardeningPrecondition::REINSPECT_BEFORE_EXECUTION,
                'Future execution must reinspect current state immediately before changing anything.'
            ),
        ];
    }

    /**
     * @param HardeningRollbackRequirement[] $rollback_requirements
     */
    final protected function manual_ready_plan(
        HardeningAssessment $assessment,
        HardeningManualAction $manual,
        string $target,
        string $action_description,
        string $impact,
        string $reversibility,
        array $rollback_requirements,
        string $explanation
    ): HardeningRemediationPlan {
        return HardeningRemediationPlan::create(
            $this->control,
            $assessment,
            HardeningRemediationPlanStatus::ready(),
            HardeningRemediationCapability::supported(),
            HardeningRemediationAction::create(
                $this->control->id(),
                HardeningRemediationActionType::MANUAL_ACTION,
                $target,
                $assessment->desired_state(),
                $action_description,
                $manual
            ),
            $this->manual_preconditions(),
            $impact,
            $reversibility,
            $rollback_requirements,
            true,
            $explanation
        );
    }

    /**
     * A ready automatic proposal for the pilot control: ready
     * status, supported capability, a non-manual action, every
     * precondition satisfied, explicit impact, reversibility,
     * rollback capture requirements, and idempotency. Only the
     * pilot planner uses this; every other planner keeps its
     * manual or unsupported strategy.
     *
     * @param HardeningRollbackRequirement[] $rollback_requirements
     */
    final protected function automatic_ready_plan(
        HardeningAssessment $assessment,
        string $target,
        string $action_description,
        string $impact,
        string $reversibility,
        array $rollback_requirements,
        string $explanation
    ): HardeningRemediationPlan {
        return HardeningRemediationPlan::create(
            $this->control,
            $assessment,
            HardeningRemediationPlanStatus::ready(),
            HardeningRemediationCapability::supported(),
            HardeningRemediationAction::create(
                $this->control->id(),
                HardeningRemediationActionType::AUTOMATIC_ACTION,
                $target,
                $assessment->desired_state(),
                $action_description
            ),
            $this->manual_preconditions(),
            $impact,
            $reversibility,
            $rollback_requirements,
            true,
            $explanation
        );
    }

    /**
     * A manual proposal whose desired state is unknown: the change
     * is understood but planning cannot complete safely.
     *
     * @param HardeningRollbackRequirement[] $rollback_requirements
     */
    final protected function blocked_manual_plan(
        HardeningAssessment $assessment,
        HardeningManualAction $manual,
        string $target,
        string $action_description,
        string $impact,
        string $reversibility,
        array $rollback_requirements
    ): HardeningRemediationPlan {
        return HardeningRemediationPlan::create(
            $this->control,
            $assessment,
            HardeningRemediationPlanStatus::blocked(),
            HardeningRemediationCapability::blocked(),
            HardeningRemediationAction::create(
                $this->control->id(),
                HardeningRemediationActionType::MANUAL_ACTION,
                $target,
                $assessment->desired_state(),
                $action_description,
                $manual
            ),
            [
                $this->satisfied_precondition(
                    HardeningPrecondition::ASSESSMENT_IS_NON_COMPLIANT,
                    'The latest assessment reports this control as non-compliant.'
                ),
                $this->failed_precondition(
                    HardeningPrecondition::TARGET_STATE_IS_KNOWN,
                    'The desired state is not known, so no proposal can complete.'
                ),
                $this->satisfied_precondition(
                    HardeningPrecondition::REINSPECT_BEFORE_EXECUTION,
                    'Future execution must reinspect current state immediately before changing anything.'
                ),
            ],
            $impact,
            $reversibility,
            $rollback_requirements,
            true,
            'Planning is blocked. The desired state is not known.'
        );
    }

    final protected function unsupported_plan(HardeningAssessment $assessment, string $reason): HardeningRemediationPlan
    {
        return HardeningRemediationPlan::create(
            $this->control,
            $assessment,
            HardeningRemediationPlanStatus::unsupported(),
            HardeningRemediationCapability::unsupported(),
            HardeningRemediationAction::create(
                $this->control->id(),
                HardeningRemediationActionType::UNSUPPORTED_ACTION,
                $this->control->id(),
                $assessment->desired_state(),
                $reason
            ),
            [],
            HardeningRemediationImpact::LOW,
            HardeningRemediationReversibility::UNKNOWN,
            [],
            true,
            'Automatic remediation is not available yet. Kumaro Shield can assess this control.'
        );
    }

    private function not_required_plan(HardeningAssessment $assessment): HardeningRemediationPlan
    {
        return HardeningRemediationPlan::create(
            $this->control,
            $assessment,
            HardeningRemediationPlanStatus::not_required(),
            HardeningRemediationCapability::not_required(),
            null,
            [],
            HardeningRemediationImpact::LOW,
            HardeningRemediationReversibility::UNKNOWN,
            [],
            true,
            'No change required. The control already meets policy.'
        );
    }

    private function indeterminate_plan(HardeningAssessment $assessment): HardeningRemediationPlan
    {
        return HardeningRemediationPlan::create(
            $this->control,
            $assessment,
            HardeningRemediationPlanStatus::indeterminate(),
            HardeningRemediationCapability::unsupported(),
            null,
            [],
            HardeningRemediationImpact::LOW,
            HardeningRemediationReversibility::UNKNOWN,
            [],
            true,
            'Planning could not establish the current state safely.'
        );
    }
}
