<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Event;

/**
 * Stable security-event type (M2.1 foundation).
 *
 * Machine-readable dotted identifiers such as
 * `authentication.login_failed`: 2-4 dot-separated segments of
 * lowercase letters, digits and underscores, each starting with a
 * letter, 128 chars max. Independent of display strings (never
 * translated) and never derived from class names. No production
 * event-type constants ship in M2.1 — detectors do not exist yet,
 * so any constant would be speculative.
 */
final class SecurityEventType
{
    /**
     * Type shape: 2-4 dotted segments, each starting with a letter.
     */
    public const PATTERN = '/^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,3}$/';

    /**
     * Maximum total length in characters.
     */
    public const MAX_LENGTH = 128;

    /**
     * @var string
     */
    private $value;

    /**
     * @throws \InvalidArgumentException When the type value is malformed.
     */
    public function __construct(string $value)
    {
        if (strlen($value) > self::MAX_LENGTH || preg_match(self::PATTERN, $value) !== 1) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid security event type "%s". Use 2-4 dot-separated segments of lowercase letters, digits and underscores.',
                    $value // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        $this->value = $value;
    }

    public function value(): string
    {
        return $this->value;
    }

    public function equals(SecurityEventType $other): bool
    {
        return $this->value === $other->value;
    }
}
