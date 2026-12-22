<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationPlan;
use Kumaro\Shield\Support\Identifier;

/**
 * Typed execution intent (M4.3 safety).
 *
 * Carries only validated domain data: which control, the
 * assessment the administrator saw, and the plan built from it.
 * No capabilities, no nonces, no raw request data, no option
 * names, paths, SQL, callbacks, or desired values — the desired
 * state always comes from server-side policy via the bound
 * assessment, and authorization is verified at the admin
 * boundary before the executor is ever invoked. Freshness is
 * not assumed: the executor reinspects before touching anything.
 */
final class HardeningExecutionRequest
{
    /**
     * @var string
     */
    private $control_id;

    /**
     * @var HardeningAssessment
     */
    private $expected_assessment;

    /**
     * @var HardeningRemediationPlan
     */
    private $plan;

    private function __construct(
        string $control_id,
        HardeningAssessment $expected_assessment,
        HardeningRemediationPlan $plan
    ) {
        $this->control_id          = $control_id;
        $this->expected_assessment = $expected_assessment;
        $this->plan                = $plan;
    }

    /**
     * @throws \InvalidArgumentException When identifiers disagree.
     */
    public static function create(
        string $control_id,
        HardeningAssessment $expected_assessment,
        HardeningRemediationPlan $plan
    ): self {
        Identifier::assert_valid($control_id, 'execution control identifier');

        if ($expected_assessment->control()->id() !== $control_id) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Execution assessment control "%s" does not match requested control "%s".',
                    $expected_assessment->control()->id(), // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    $control_id // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        if ($plan->control()->id() !== $control_id) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Execution plan control "%s" does not match requested control "%s".',
                    $plan->control()->id(), // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    $control_id // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        return new self($control_id, $expected_assessment, $plan);
    }

    public function control_id(): string
    {
        return $this->control_id;
    }

    public function expected_assessment(): HardeningAssessment
    {
        return $this->expected_assessment;
    }

    public function plan(): HardeningRemediationPlan
    {
        return $this->plan;
    }
}
