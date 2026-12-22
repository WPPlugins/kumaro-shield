<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Saturating counter primitive (M7.2).
 *
 * Counters saturate at a platform-safe maximum instead of
 * overflowing: 2147483647 fits even 32-bit PHP integers, so
 * saturation can never wrap into a smaller value and alter a
 * security interpretation. Saturation is a ceiling, never a
 * verdict — a maxed counter means "at least this many".
 */
final class AbuseCounter
{
    public const MAX_VALUE = 2147483647;

    private function __construct()
    {
    }

    /**
     * Overflow-safe saturating addition of non-negative amounts.
     *
     * @throws \InvalidArgumentException On negative operands.
     */
    public static function saturate_add(int $current, int $amount): int
    {
        if ($current < 0 || $amount < 0) {
            throw new \InvalidArgumentException('Abuse counter operands cannot be negative.');
        }

        if ($current > self::MAX_VALUE - $amount) {
            return self::MAX_VALUE;
        }

        return $current + $amount;
    }

    public static function is_valid_value(int $value): bool
    {
        return $value >= 0 && $value <= self::MAX_VALUE;
    }
}
