<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

/**
 * Operational change-risk classification (M4.2 planning).
 *
 * Impact describes the operational risk of the proposed change —
 * never security severity, never a numeric score. Plans that
 * propose no change carry low impact, documented as "no change
 * proposed" rather than "safe to change".
 */
final class HardeningRemediationImpact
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

    public static function is_valid(string $impact): bool
    {
        return in_array($impact, self::all(), true);
    }

    private function __construct()
    {
    }
}
