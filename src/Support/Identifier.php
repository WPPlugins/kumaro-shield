<?php

declare(strict_types=1);

namespace Kumaro\Shield\Support;

/**
 * Shared project-identifier rules (M2.1 kernel).
 *
 * Module identifiers and security-event sources obey the same shape so
 * validation logic cannot drift between subsystems. Small on purpose:
 * one pattern, one assertion, no registry, no I/O.
 */
final class Identifier
{
    /**
     * Identifier shape: lowercase letters, digits, underscores, max 64 chars.
     */
    public const PATTERN = '/^[a-z0-9_]{1,64}$/';

    /**
     * @throws \InvalidArgumentException When the identifier is malformed.
     */
    public static function assert_valid(string $id, string $label = 'identifier'): void
    {
        if (preg_match(self::PATTERN, $id) !== 1) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid Kumaro Shield %s "%s". Use 1-64 lowercase letters, digits and underscores.',
                    $label, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    $id // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }
    }
}
