<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

use Kumaro\Shield\Support\Identifier;

/**
 * Bounded execution audit record (M4.3 safety).
 *
 * Fixed control/state codes only: which control, what the
 * outcome was, the pre-mutation state code, and the desired
 * state code. No usernames, no IPs, no cookies, headers,
 * nonces, credentials, configuration content, filesystem
 * content, request payloads, or raw exceptions — the recorder
 * cannot leak what it never receives.
 */
final class HardeningExecutionAudit
{
    public const MAX_STATE_CODE_LENGTH = 120;

    /**
     * @var string
     */
    private $control_id;

    /**
     * @var string Execution result value (applied/failed/rolled_back/rollback_failed).
     */
    private $result;

    /**
     * @var string
     */
    private $previous_state_code;

    /**
     * @var string
     */
    private $desired_state_code;

    private function __construct(
        string $control_id,
        string $result,
        string $previous_state_code,
        string $desired_state_code
    ) {
        $this->control_id          = $control_id;
        $this->result              = $result;
        $this->previous_state_code = $previous_state_code;
        $this->desired_state_code  = $desired_state_code;
    }

    /**
     * @throws \InvalidArgumentException When any field is malformed.
     */
    public static function create(
        string $control_id,
        string $result,
        string $previous_state_code,
        string $desired_state_code
    ): self {
        Identifier::assert_valid($control_id, 'execution audit control identifier');

        $status = HardeningExecutionStatus::from_string($result);

        if ($status->value() !== HardeningExecutionStatus::APPLIED
            && $status->value() !== HardeningExecutionStatus::FAILED
            && $status->value() !== HardeningExecutionStatus::ROLLED_BACK
            && $status->value() !== HardeningExecutionStatus::ROLLBACK_FAILED
        ) {
            throw new \InvalidArgumentException(
                sprintf('Execution audit records only mutation attempts, not "%s".', $result) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        self::assert_state_code($control_id, $previous_state_code, 'previous');
        self::assert_state_code($control_id, $desired_state_code, 'desired');

        return new self($control_id, $result, $previous_state_code, $desired_state_code);
    }

    public function control_id(): string
    {
        return $this->control_id;
    }

    public function result(): string
    {
        return $this->result;
    }

    public function previous_state_code(): string
    {
        return $this->previous_state_code;
    }

    public function desired_state_code(): string
    {
        return $this->desired_state_code;
    }

    /**
     * @throws \InvalidArgumentException When a state code is unbounded.
     */
    private static function assert_state_code(string $control_id, string $code, string $label): void
    {
        if ($code === '' || strlen($code) > self::MAX_STATE_CODE_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid execution audit %s state code for "%s". Use 1-%d characters.',
                    $label, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    $control_id, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    self::MAX_STATE_CODE_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }
    }
}
