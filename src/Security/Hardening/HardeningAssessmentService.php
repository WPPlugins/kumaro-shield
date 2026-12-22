<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening;

use Kumaro\Shield\Security\Hardening\Inspector\HardeningInspector;

/**
 * Hardening-assessment orchestration (M4.1 detection foundation).
 *
 * Receives registered controls, looks up desired policy, asks the
 * matching inspector for current state, and returns typed
 * assessments in registry order. No rendering, no mutation, no
 * persistence, no event emission — assessment is a pure read.
 *
 * Isolation: one failing inspector degrades only its own control
 * to indeterminate; unrelated assessments are unaffected.
 * Controls without a registered inspector are reported as
 * indeterminate rather than skipped, so nothing goes silently
 * unassessed.
 */
final class HardeningAssessmentService
{
    /**
     * @var HardeningControlRegistry
     */
    private $registry;

    /**
     * @var HardeningPolicy
     */
    private $policy;

    /**
     * @var array<string,HardeningInspector> Inspectors keyed by control identifier.
     */
    private $inspectors;

    /**
     * @param array<mixed> $inspectors One inspector per control identifier; each one is validated.
     *
     * @throws \InvalidArgumentException When a non-inspector entry is given.
     * @throws \LogicException When two inspectors claim one control.
     */
    public function __construct(
        HardeningControlRegistry $registry,
        HardeningPolicy $policy,
        array $inspectors = []
    ) {
        $mapped = [];

        foreach ($inspectors as $inspector) {
            if (!$inspector instanceof HardeningInspector) {
                throw new \InvalidArgumentException(
                    'Hardening inspectors must implement HardeningInspector.'
                );
            }

            $id = $inspector->control_id();

            if (array_key_exists($id, $mapped)) {
                throw new \LogicException(
                    sprintf('Duplicate hardening inspector for control "%s".', $id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }

            $mapped[$id] = $inspector;
        }

        $this->registry   = $registry;
        $this->policy     = $policy;
        $this->inspectors = $mapped;
    }

    /**
     * Assess every registered control, in registry order.
     *
     * @return HardeningAssessment[]
     */
    public function assess_all(): array
    {
        $assessments = [];

        foreach ($this->registry->all() as $control) {
            $assessments[] = $this->assess_control($control);
        }

        return $assessments;
    }

    /**
     * Assess one control identifier, or null when unknown.
     */
    public function assess(string $control_id): ?HardeningAssessment
    {
        $control = $this->registry->get($control_id);

        if ($control === null) {
            return null;
        }

        return $this->assess_control($control);
    }

    private function assess_control(HardeningControl $control): HardeningAssessment
    {
        $id = $control->id();

        if (!isset($this->inspectors[$id])) {
            return HardeningAssessment::create(
                $control,
                HardeningStatus::indeterminate(),
                'unknown',
                $this->desired_for($id),
                'No inspector is registered for this control.'
            );
        }

        try {
            return $this->inspectors[$id]->inspect();
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: hardening assessment could not be completed.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the control degrades to an indeterminate assessment, never a guessed verdict.

            return HardeningAssessment::create(
                $control,
                HardeningStatus::indeterminate(),
                'unknown',
                $this->desired_for($id),
                'This assessment could not be completed.'
            );
        }
    }

    private function desired_for(string $control_id): string
    {
        $desired = $this->policy->desired_state_for($control_id);

        return $desired !== null ? $desired : 'unknown';
    }
}
