<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening;

use Kumaro\Shield\Support\Identifier;

/**
 * Desired state for one hardening control (M4.1 detection foundation).
 *
 * Immutable value object pairing a control identifier with the
 * bounded machine-readable state policy wants. Intent only: no
 * inspection, no WordPress access, no mutation.
 */
final class HardeningControlPolicy
{
    public const MAX_DESIRED_STATE_LENGTH = 120;

    /**
     * @var string
     */
    private $control_id;

    /**
     * @var string
     */
    private $desired_state;

    private function __construct(string $control_id, string $desired_state)
    {
        $this->control_id    = $control_id;
        $this->desired_state = $desired_state;
    }

    /**
     * @throws \InvalidArgumentException When the identifier or state is malformed.
     */
    public static function create(string $control_id, string $desired_state): self
    {
        Identifier::assert_valid($control_id, 'hardening control identifier');

        if ($desired_state === '' || strlen($desired_state) > self::MAX_DESIRED_STATE_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid desired state for "%s". Use 1-%d characters.',
                    $control_id, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    self::MAX_DESIRED_STATE_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        return new self($control_id, $desired_state);
    }

    public function control_id(): string
    {
        return $this->control_id;
    }

    public function desired_state(): string
    {
        return $this->desired_state;
    }
}
