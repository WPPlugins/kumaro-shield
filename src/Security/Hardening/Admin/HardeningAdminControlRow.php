<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;
use Kumaro\Shield\Security\Hardening\HardeningControl;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationPlan;

/**
 * Immutable per-control admin row (M4.8 administration).
 *
 * Binds one catalog control to its current assessment (null
 * when assessments degraded), its remediation plan (null
 * when planning degraded or unavailable), and its
 * view-only attention level. Prepared by the view service;
 * renderers never compute it and never call repositories.
 */
final class HardeningAdminControlRow
{
    /**
     * @var HardeningControl
     */
    private $control;

    /**
     * @var HardeningAssessment|null
     */
    private $assessment;

    /**
     * @var HardeningRemediationPlan|null
     */
    private $plan;

    /**
     * @var string
     */
    private $attention;

    private function __construct(
        HardeningControl $control,
        ?HardeningAssessment $assessment,
        ?HardeningRemediationPlan $plan,
        string $attention
    ) {
        $this->control    = $control;
        $this->assessment = $assessment;
        $this->plan       = $plan;
        $this->attention  = $attention;
    }

    /**
     * @throws \InvalidArgumentException When identities disagree or the attention level is unknown.
     */
    public static function create(
        HardeningControl $control,
        ?HardeningAssessment $assessment,
        ?HardeningRemediationPlan $plan,
        string $attention
    ): self {
        if (!HardeningAttention::is_valid($attention)) {
            throw new \InvalidArgumentException(
                sprintf('Unknown hardening attention level "%s".', $attention) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        if ($assessment !== null && $assessment->control()->id() !== $control->id()) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Hardening control row assessment for "%s" does not match control "%s".',
                    $assessment->control()->id(), // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    $control->id() // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        if ($plan !== null && $plan->control()->id() !== $control->id()) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Hardening control row plan for "%s" does not match control "%s".',
                    $plan->control()->id(), // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    $control->id() // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        return new self($control, $assessment, $plan, $attention);
    }

    public function control(): HardeningControl
    {
        return $this->control;
    }

    public function assessment(): ?HardeningAssessment
    {
        return $this->assessment;
    }

    public function plan(): ?HardeningRemediationPlan
    {
        return $this->plan;
    }

    public function attention(): string
    {
        return $this->attention;
    }
}
