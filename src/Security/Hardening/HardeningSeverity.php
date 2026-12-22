<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening;

/**
 * Control importance for hardening controls (M4.1 detection foundation).
 *
 * Deliberately coarse: low/medium/high with no numeric weights and no
 * global risk score. Importance informs future UI ordering only; it
 * never changes assessment semantics.
 */
final class HardeningSeverity
{
    public const LOW    = 'low';
    public const MEDIUM = 'medium';
    public const HIGH   = 'high';

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::LOW,
            self::MEDIUM,
            self::HIGH,
        ];
    }

    public static function is_valid(string $severity): bool
    {
        return in_array($severity, self::all(), true);
    }

    private function __construct()
    {
    }
}
