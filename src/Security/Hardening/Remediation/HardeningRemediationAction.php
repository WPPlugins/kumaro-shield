<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

use Kumaro\Shield\Support\Identifier;

/**
 * Typed remediation proposal (M4.2 planning).
 *
 * Describes intent only: which control, what kind of change, what
 * target, what desired value, and why — plus the structured
 * manual instructions when the strategy is manual. It carries no
 * callbacks, no closures, no executable payloads, and no raw SQL;
 * there is nothing here a future executor could mistake for code.
 */
final class HardeningRemediationAction
{
    public const MAX_TARGET_LENGTH        = 120;
    public const MAX_DESIRED_VALUE_LENGTH = 120;
    public const MAX_DESCRIPTION_LENGTH   = 500;

    /**
     * @var string
     */
    private $control_id;

    /**
     * @var string One of the HardeningRemediationActionType values.
     */
    private $action_type;

    /**
     * @var string Bounded identifier of what would change.
     */
    private $target;

    /**
     * @var string Bounded desired value for the target.
     */
    private $desired_value;

    /**
     * @var string Short plain-language description.
     */
    private $description;

    /**
     * @var HardeningManualAction|null Structured instructions, present only for manual actions.
     */
    private $manual;

    private function __construct(
        string $control_id,
        string $action_type,
        string $target,
        string $desired_value,
        string $description,
        ?HardeningManualAction $manual
    ) {
        $this->control_id    = $control_id;
        $this->action_type   = $action_type;
        $this->target        = $target;
        $this->desired_value = $desired_value;
        $this->description   = $description;
        $this->manual        = $manual;
    }

    /**
     * @throws \InvalidArgumentException When any field is malformed.
     */
    public static function create(
        string $control_id,
        string $action_type,
        string $target,
        string $desired_value,
        string $description,
        ?HardeningManualAction $manual = null
    ): self {
        Identifier::assert_valid($control_id, 'remediation action control identifier');

        if (!HardeningRemediationActionType::is_valid($action_type)) {
            throw new \InvalidArgumentException(
                sprintf('Invalid remediation action type "%s".', $action_type) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        if ($target === '' || strlen($target) > self::MAX_TARGET_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid remediation action target. Use 1-%d characters.',
                    self::MAX_TARGET_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        if ($desired_value === '' || strlen($desired_value) > self::MAX_DESIRED_VALUE_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid remediation desired value. Use 1-%d characters.',
                    self::MAX_DESIRED_VALUE_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        if ($description === '' || strlen($description) > self::MAX_DESCRIPTION_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid remediation action description. Use 1-%d characters.',
                    self::MAX_DESCRIPTION_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        if ($action_type === HardeningRemediationActionType::MANUAL_ACTION && $manual === null) {
            throw new \InvalidArgumentException(
                'Manual remediation actions require structured manual instructions.'
            );
        }

        if ($action_type !== HardeningRemediationActionType::MANUAL_ACTION && $manual !== null) {
            throw new \InvalidArgumentException(
                'Only manual remediation actions carry manual instructions.'
            );
        }

        return new self($control_id, $action_type, $target, $desired_value, $description, $manual);
    }

    public function control_id(): string
    {
        return $this->control_id;
    }

    public function action_type(): string
    {
        return $this->action_type;
    }

    public function target(): string
    {
        return $this->target;
    }

    public function desired_value(): string
    {
        return $this->desired_value;
    }

    public function description(): string
    {
        return $this->description;
    }

    public function manual(): ?HardeningManualAction
    {
        return $this->manual;
    }

    public function is_manual(): bool
    {
        return $this->action_type === HardeningRemediationActionType::MANUAL_ACTION;
    }
}
