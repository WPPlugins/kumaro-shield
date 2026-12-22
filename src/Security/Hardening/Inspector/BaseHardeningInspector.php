<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Inspector;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;
use Kumaro\Shield\Security\Hardening\HardeningControl;
use Kumaro\Shield\Security\Hardening\HardeningControlPolicy;
use Kumaro\Shield\Security\Hardening\HardeningEnvironment;
use Kumaro\Shield\Security\Hardening\HardeningStatus;
use Kumaro\Shield\Security\Hardening\HardeningUnsupportedException;

/**
 * Shared inspector plumbing (M4.1 detection foundation).
 *
 * Binds one control to its desired-state policy and the read-only
 * environment, and offers small builders so concrete inspectors
 * contain only detection logic. Assessment construction always
 * reuses the policy desired state, keeping current-state
 * observation and desired policy in their separate lanes.
 */
abstract class BaseHardeningInspector implements HardeningInspector
{
    /**
     * @var HardeningControl
     */
    private $control;

    /**
     * @var HardeningControlPolicy
     */
    private $policy;

    /**
     * @var HardeningEnvironment
     */
    private $environment;

    /**
     * @throws \InvalidArgumentException When the policy belongs to another control.
     */
    public function __construct(
        HardeningControl $control,
        HardeningControlPolicy $policy,
        HardeningEnvironment $environment
    ) {
        if ($policy->control_id() !== $control->id()) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Hardening inspector policy mismatch: control "%s" cannot use policy for "%s".',
                    $control->id(), // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    $policy->control_id() // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        $this->control     = $control;
        $this->policy      = $policy;
        $this->environment = $environment;
    }

    public function control_id(): string
    {
        return $this->control->id();
    }

    final protected function control(): HardeningControl
    {
        return $this->control;
    }

    final protected function environment(): HardeningEnvironment
    {
        return $this->environment;
    }

    final protected function desired_state(): string
    {
        return $this->policy->desired_state();
    }

    final protected function assess_compliant(string $current_state, string $explanation): HardeningAssessment
    {
        return HardeningAssessment::create(
            $this->control,
            HardeningStatus::compliant(),
            $current_state,
            $this->desired_state(),
            $explanation
        );
    }

    final protected function assess_non_compliant(string $current_state, string $explanation): HardeningAssessment
    {
        return HardeningAssessment::create(
            $this->control,
            HardeningStatus::non_compliant(),
            $current_state,
            $this->desired_state(),
            $explanation
        );
    }

    final protected function assess_indeterminate(string $current_state, string $explanation): HardeningAssessment
    {
        return HardeningAssessment::create(
            $this->control,
            HardeningStatus::indeterminate(),
            $current_state,
            $this->desired_state(),
            $explanation
        );
    }

    final protected function assess_unsupported(string $current_state, string $explanation): HardeningAssessment
    {
        return HardeningAssessment::create(
            $this->control,
            HardeningStatus::unsupported(),
            $current_state,
            $this->desired_state(),
            $explanation
        );
    }

    /**
     * Whether an unsupported signal was raised. Concrete inspectors
     * catch the unsupported exception type first so genuinely
     * inapplicable environments are never reported as indeterminate.
     */
    final protected function is_unsupported(\Throwable $e): bool
    {
        return $e instanceof HardeningUnsupportedException;
    }
}
