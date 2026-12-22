<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

/**
 * Rollback-capture requirement for one remediation proposal
 * (M4.2 planning).
 *
 * Describes what information a future executor must capture
 * before changing anything — never the captured values
 * themselves. Nothing is captured, persisted, or restored in
 * this milestone; rollback execution belongs to a later
 * milestone with its own design.
 */
final class HardeningRollbackRequirement
{
    public const PREVIOUS_CONSTANT_STATE = 'previous_constant_state';
    public const PREVIOUS_OPTION_VALUE   = 'previous_option_value';
    public const PREVIOUS_FILTER_STATE   = 'previous_filter_state';
    public const PREVIOUS_POLICY_STATE   = 'previous_policy_state';

    public const MAX_TARGET_LENGTH      = 120;
    public const MAX_DESCRIPTION_LENGTH = 200;

    /**
     * @return array<int,string>
     */
    public static function known_capture_types(): array
    {
        return [
            self::PREVIOUS_CONSTANT_STATE,
            self::PREVIOUS_OPTION_VALUE,
            self::PREVIOUS_FILTER_STATE,
            self::PREVIOUS_POLICY_STATE,
        ];
    }

    public static function is_known_capture_type(string $capture_type): bool
    {
        return in_array($capture_type, self::known_capture_types(), true);
    }

    /**
     * @var string Bounded identifier of what must be captured.
     */
    private $target;

    /**
     * @var string One of the known capture types.
     */
    private $capture_type;

    /**
     * @var string Short plain-language description.
     */
    private $description;

    private function __construct(string $target, string $capture_type, string $description)
    {
        $this->target       = $target;
        $this->capture_type = $capture_type;
        $this->description  = $description;
    }

    /**
     * @throws \InvalidArgumentException When any field is malformed.
     */
    public static function create(string $target, string $capture_type, string $description): self
    {
        if ($target === '' || strlen($target) > self::MAX_TARGET_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid rollback requirement target. Use 1-%d characters.',
                    self::MAX_TARGET_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        if (!self::is_known_capture_type($capture_type)) {
            throw new \InvalidArgumentException(
                sprintf('Invalid rollback capture type "%s".', $capture_type) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        if ($description === '' || strlen($description) > self::MAX_DESCRIPTION_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid rollback requirement description. Use 1-%d characters.',
                    self::MAX_DESCRIPTION_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        return new self($target, $capture_type, $description);
    }

    public function target(): string
    {
        return $this->target;
    }

    public function capture_type(): string
    {
        return $this->capture_type;
    }

    public function description(): string
    {
        return $this->description;
    }
}
