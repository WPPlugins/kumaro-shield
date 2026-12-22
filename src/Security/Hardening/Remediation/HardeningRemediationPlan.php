<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;
use Kumaro\Shield\Security\Hardening\HardeningControl;

/**
 * Immutable typed remediation plan (M4.2 planning).
 *
 * Binds one assessment to its planning outcome: plan status,
 * capability, proposed action (or null when nothing is proposed),
 * preconditions, operational impact, reversibility, rollback
 * capture requirements, idempotency declaration, and a short
 * explanation. Ephemeral and in-memory — never persisted,
 * never executed.
 *
 * Illegal states are unrepresentable: ready requires every
 * precondition satisfied; blocked requires an unsatisfied one;
 * not-required carries no action; unsupported carries no
 * automatic proposal; supported always proposes. These
 * invariants make a false READY structurally impossible.
 */
final class HardeningRemediationPlan
{
    public const MAX_PRECONDITIONS         = 8;
    public const MAX_ROLLBACK_REQUIREMENTS = 8;
    public const MAX_EXPLANATION_LENGTH    = 200;

    /**
     * @var HardeningControl
     */
    private $control;

    /**
     * @var HardeningAssessment
     */
    private $assessment;

    /**
     * @var HardeningRemediationPlanStatus
     */
    private $status;

    /**
     * @var HardeningRemediationCapability
     */
    private $capability;

    /**
     * @var HardeningRemediationAction|null
     */
    private $action;

    /**
     * @var HardeningPrecondition[]
     */
    private $preconditions;

    /**
     * @var string One of the HardeningRemediationImpact values.
     */
    private $impact;

    /**
     * @var string One of the HardeningRemediationReversibility values.
     */
    private $reversibility;

    /**
     * @var HardeningRollbackRequirement[]
     */
    private $rollback_requirements;

    /**
     * @var bool Whether repeating the same desired state is safe.
     */
    private $idempotent;

    /**
     * @var string
     */
    private $explanation;

    /**
     * @param HardeningPrecondition[] $preconditions Already validated entries.
     * @param HardeningRollbackRequirement[] $rollback_requirements Already validated entries.
     */
    private function __construct(
        HardeningControl $control,
        HardeningAssessment $assessment,
        HardeningRemediationPlanStatus $status,
        HardeningRemediationCapability $capability,
        ?HardeningRemediationAction $action,
        array $preconditions,
        string $impact,
        string $reversibility,
        array $rollback_requirements,
        bool $idempotent,
        string $explanation
    ) {
        $this->control               = $control;
        $this->assessment            = $assessment;
        $this->status                = $status;
        $this->capability            = $capability;
        $this->action                = $action;
        $this->preconditions         = $preconditions;
        $this->impact                = $impact;
        $this->reversibility         = $reversibility;
        $this->rollback_requirements = $rollback_requirements;
        $this->idempotent            = $idempotent;
        $this->explanation           = $explanation;
    }

    /**
     * @param array<mixed> $preconditions Validated precondition entries.
     * @param array<mixed> $rollback_requirements Validated rollback entries.
     *
     * @throws \InvalidArgumentException When types, bounds, or state invariants fail.
     */
    public static function create(
        HardeningControl $control,
        HardeningAssessment $assessment,
        HardeningRemediationPlanStatus $status,
        HardeningRemediationCapability $capability,
        ?HardeningRemediationAction $action,
        array $preconditions,
        string $impact,
        string $reversibility,
        array $rollback_requirements,
        bool $idempotent,
        string $explanation
    ): self {
        if ($assessment->control()->id() !== $control->id()) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Remediation plan control "%s" does not match assessment control "%s". Stale assessments must never be planned blindly.',
                    $control->id(), // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    $assessment->control()->id() // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        if ($action !== null && $action->control_id() !== $control->id()) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Remediation action control "%s" does not match plan control "%s".',
                    $action->control_id(), // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    $control->id() // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        $checked_preconditions = self::checked_preconditions($control->id(), $preconditions);
        $checked_rollback      = self::checked_rollback($control->id(), $rollback_requirements);

        if (!HardeningRemediationImpact::is_valid($impact)) {
            throw new \InvalidArgumentException(
                sprintf('Invalid remediation impact "%s" for "%s".', $impact, $control->id()) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal identifier + rejected-value diagnostics; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        if (!HardeningRemediationReversibility::is_valid($reversibility)) {
            throw new \InvalidArgumentException(
                sprintf('Invalid remediation reversibility "%s" for "%s".', $reversibility, $control->id()) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal identifier + rejected-value diagnostics; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        if ($explanation === '' || strlen($explanation) > self::MAX_EXPLANATION_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid remediation explanation for "%s". Use 1-%d characters.',
                    $control->id(), // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    self::MAX_EXPLANATION_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        self::assert_state_invariants($control->id(), $status, $capability, $action, $checked_preconditions);

        return new self(
            $control,
            $assessment,
            $status,
            $capability,
            $action,
            $checked_preconditions,
            $impact,
            $reversibility,
            $checked_rollback,
            $idempotent,
            $explanation
        );
    }

    public function control(): HardeningControl
    {
        return $this->control;
    }

    public function assessment(): HardeningAssessment
    {
        return $this->assessment;
    }

    public function status(): HardeningRemediationPlanStatus
    {
        return $this->status;
    }

    public function capability(): HardeningRemediationCapability
    {
        return $this->capability;
    }

    public function action(): ?HardeningRemediationAction
    {
        return $this->action;
    }

    /**
     * @return HardeningPrecondition[]
     */
    public function preconditions(): array
    {
        return $this->preconditions;
    }

    public function impact(): string
    {
        return $this->impact;
    }

    public function reversibility(): string
    {
        return $this->reversibility;
    }

    /**
     * @return HardeningRollbackRequirement[]
     */
    public function rollback_requirements(): array
    {
        return $this->rollback_requirements;
    }

    public function is_idempotent(): bool
    {
        return $this->idempotent;
    }

    public function explanation(): string
    {
        return $this->explanation;
    }

    /**
     * @param array<mixed> $preconditions
     * @return HardeningPrecondition[]
     */
    private static function checked_preconditions(string $control_id, array $preconditions): array
    {
        if (count($preconditions) > self::MAX_PRECONDITIONS) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Too many remediation preconditions for "%s". At most %d allowed.',
                    $control_id, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    self::MAX_PRECONDITIONS // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        foreach ($preconditions as $precondition) {
            if (!$precondition instanceof HardeningPrecondition) {
                throw new \InvalidArgumentException(
                    sprintf('Remediation preconditions for "%s" must be HardeningPrecondition instances.', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }
        }

        return array_values($preconditions);
    }

    /**
     * @param array<mixed> $rollback_requirements
     * @return HardeningRollbackRequirement[]
     */
    private static function checked_rollback(string $control_id, array $rollback_requirements): array
    {
        if (count($rollback_requirements) > self::MAX_ROLLBACK_REQUIREMENTS) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Too many rollback requirements for "%s". At most %d allowed.',
                    $control_id, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    self::MAX_ROLLBACK_REQUIREMENTS // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        foreach ($rollback_requirements as $requirement) {
            if (!$requirement instanceof HardeningRollbackRequirement) {
                throw new \InvalidArgumentException(
                    sprintf('Rollback requirements for "%s" must be HardeningRollbackRequirement instances.', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }
        }

        return array_values($rollback_requirements);
    }

    /**
     * @param HardeningPrecondition[] $preconditions
     */
    private static function assert_state_invariants(
        string $control_id,
        HardeningRemediationPlanStatus $status,
        HardeningRemediationCapability $capability,
        ?HardeningRemediationAction $action,
        array $preconditions
    ): void {
        if ($status->value() === HardeningRemediationPlanStatus::READY) {
            if ($capability->value() !== HardeningRemediationCapability::SUPPORTED) {
                throw new \InvalidArgumentException(
                    sprintf('Ready remediation plans for "%s" require supported capability.', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }

            foreach ($preconditions as $precondition) {
                if (!$precondition->is_satisfied()) {
                    throw new \InvalidArgumentException(
                        sprintf('Ready remediation plans for "%s" require every precondition satisfied.', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    );
                }
            }
        }

        if ($status->value() === HardeningRemediationPlanStatus::BLOCKED) {
            if ($capability->value() !== HardeningRemediationCapability::BLOCKED) {
                throw new \InvalidArgumentException(
                    sprintf('Blocked remediation plans for "%s" require blocked capability.', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }

            $has_unsatisfied = false;

            foreach ($preconditions as $precondition) {
                if (!$precondition->is_satisfied()) {
                    $has_unsatisfied = true;

                    break;
                }
            }

            if (!$has_unsatisfied) {
                throw new \InvalidArgumentException(
                    sprintf('Blocked remediation plans for "%s" require an unsatisfied precondition.', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }
        }

        if ($status->value() === HardeningRemediationPlanStatus::UNSUPPORTED
            && $capability->value() !== HardeningRemediationCapability::UNSUPPORTED
        ) {
            throw new \InvalidArgumentException(
                sprintf('Unsupported remediation plans for "%s" require unsupported capability.', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        if ($status->value() === HardeningRemediationPlanStatus::INDETERMINATE
            && $capability->value() !== HardeningRemediationCapability::UNSUPPORTED
        ) {
            throw new \InvalidArgumentException(
                sprintf('Indeterminate remediation plans for "%s" carry no capability claim.', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        if ($status->value() === HardeningRemediationPlanStatus::NOT_REQUIRED
            || $capability->value() === HardeningRemediationCapability::NOT_REQUIRED
        ) {
            if ($status->value() !== HardeningRemediationPlanStatus::NOT_REQUIRED
                || $capability->value() !== HardeningRemediationCapability::NOT_REQUIRED
                || $action !== null
            ) {
                throw new \InvalidArgumentException(
                    sprintf('Not-required remediation plans for "%s" carry no action and matching status.', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }
        }

        if ($capability->value() === HardeningRemediationCapability::UNSUPPORTED
            && $action !== null
            && $action->action_type() !== HardeningRemediationActionType::UNSUPPORTED_ACTION
        ) {
            throw new \InvalidArgumentException(
                sprintf('Unsupported remediation plans for "%s" propose nothing automatic.', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        if ($capability->value() === HardeningRemediationCapability::SUPPORTED
            && ($action === null || ($action->action_type() !== HardeningRemediationActionType::MANUAL_ACTION
                && $action->action_type() !== HardeningRemediationActionType::AUTOMATIC_ACTION))
        ) {
            throw new \InvalidArgumentException(
                sprintf('Supported remediation plans for "%s" require a manual or automatic proposal.', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        if ($capability->value() === HardeningRemediationCapability::BLOCKED && $action === null) {
            throw new \InvalidArgumentException(
                sprintf('Blocked remediation plans for "%s" require the blocked proposal.', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }
    }
}
