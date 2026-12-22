<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

use Kumaro\Shield\Support\Identifier;

/**
 * One explicit remediation precondition (M4.2 planning).
 *
 * Immutable value object: a stable machine-readable code, a short
 * plain-language description, and whether the condition holds.
 * Preconditions describe planning-time facts only — never browser
 * or request authorization, which stays at the administrative
 * boundary with any future executor.
 *
 * The reinspection code is special: it records the obligation that
 * a future executor must reinspect current state immediately
 * before changing anything, since plans must never be trusted
 * blindly when old.
 */
final class HardeningPrecondition
{
    public const ASSESSMENT_IS_NON_COMPLIANT   = 'assessment_is_non_compliant';
    public const TARGET_STATE_IS_KNOWN         = 'target_state_is_known';
    public const ENVIRONMENT_SUPPORTS_CHANGE   = 'environment_supports_change';
    public const REQUIRED_CAPABILITY_AVAILABLE = 'required_capability_available';
    public const CONFIGURATION_SOURCE_IS_MUTABLE = 'configuration_source_is_mutable';
    public const ROLLBACK_STATE_CAN_BE_CAPTURED = 'rollback_state_can_be_captured';
    public const REINSPECT_BEFORE_EXECUTION    = 'reinspect_before_execution';

    public const MAX_DESCRIPTION_LENGTH = 200;

    /**
     * @return array<int,string>
     */
    public static function known_codes(): array
    {
        return [
            self::ASSESSMENT_IS_NON_COMPLIANT,
            self::TARGET_STATE_IS_KNOWN,
            self::ENVIRONMENT_SUPPORTS_CHANGE,
            self::REQUIRED_CAPABILITY_AVAILABLE,
            self::CONFIGURATION_SOURCE_IS_MUTABLE,
            self::ROLLBACK_STATE_CAN_BE_CAPTURED,
            self::REINSPECT_BEFORE_EXECUTION,
        ];
    }

    /**
     * @var string
     */
    private $code;

    /**
     * @var string
     */
    private $description;

    /**
     * @var bool
     */
    private $satisfied;

    private function __construct(string $code, string $description, bool $satisfied)
    {
        $this->code        = $code;
        $this->description = $description;
        $this->satisfied   = $satisfied;
    }

    /**
     * @throws \InvalidArgumentException When the code or description is malformed.
     */
    public static function create(string $code, string $description, bool $satisfied): self
    {
        Identifier::assert_valid($code, 'remediation precondition code');

        if ($description === '' || strlen($description) > self::MAX_DESCRIPTION_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid remediation precondition description for "%s". Use 1-%d characters.',
                    $code, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    self::MAX_DESCRIPTION_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        return new self($code, $description, $satisfied);
    }

    public function code(): string
    {
        return $this->code;
    }

    public function description(): string
    {
        return $this->description;
    }

    public function is_satisfied(): bool
    {
        return $this->satisfied;
    }
}
