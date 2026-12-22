<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseShadow;

/**
 * Shadow evaluation mode representation (M7.11, architecture only).
 *
 * Closed vocabulary with a safe default: OFF means no
 * hypothetical evaluation is constructed; INTERNAL_SHADOW
 * marks explicitly constructed internal evaluations (tests,
 * future explicitly opted-in harnesses). There is no public
 * setting, no admin UI, no environment-variable activation,
 * and no client-controlled activation — mode travels only
 * through explicit internal construction.
 *
 * Malformed or untrusted input coerces to OFF, never to a
 * more permissive mode. No production enforcement mode
 * exists in this vocabulary and none may be added here.
 */
final class ShadowMode
{
    public const OFF             = 'off';
    public const INTERNAL_SHADOW = 'internal_shadow';

    /**
     * @var array<int,string>
     */
    private const ALL = [
        self::OFF,
        self::INTERNAL_SHADOW,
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
     * Coerce untrusted input to the closed set; anything
     * outside becomes OFF rather than failing.
     *
     * @param mixed $candidate
     */
    public static function coerce($candidate): string
    {
        if (is_string($candidate) && self::is_valid($candidate)) {
            return $candidate;
        }

        return self::OFF;
    }

    /**
     * The only default this package knows. Production paths
     * never construct evaluations at all; when a mode value
     * is needed (result context), it starts here.
     */
    public static function default(): string
    {
        return self::OFF;
    }
}
