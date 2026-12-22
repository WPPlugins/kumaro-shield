<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseShadow;

/**
 * Conceptual future action vocabulary (M7.11, architecture only).
 *
 * Names what a future authorized candidate could hypothetically
 * recommend — never what happens. No member executes anything:
 * there is deliberately no executor, no response writer, and no
 * runtime wiring anywhere in this package. THROTTLE,
 * TEMPORARY_DENY, and CHALLENGE appear here as bounded
 * hypothetical values inside pure recommendations; a value is
 * not a mechanism.
 *
 * No permanent deny exists in this vocabulary and none may be
 * added: every restrictive member is temporary and bounded by
 * definition (see ShadowDuration).
 */
final class ShadowAction
{
    public const MONITOR        = 'monitor';
    public const THROTTLE       = 'throttle';
    public const TEMPORARY_DENY = 'temporary_deny';
    public const CHALLENGE      = 'challenge';

    /**
     * @var array<int,string>
     */
    private const ALL = [
        self::MONITOR,
        self::THROTTLE,
        self::TEMPORARY_DENY,
        self::CHALLENGE,
    ];

    private function __construct()
    {
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return self::ALL;
    }

    public static function is_valid(string $value): bool
    {
        return in_array($value, self::ALL, true);
    }

    /**
     * Whether the action would restrict the request if it were
     * ever executed (it never is in M7.11). MONITOR never does.
     */
    public static function is_restrictive(string $value): bool
    {
        return $value === self::THROTTLE
            || $value === self::TEMPORARY_DENY
            || $value === self::CHALLENGE;
    }
}
