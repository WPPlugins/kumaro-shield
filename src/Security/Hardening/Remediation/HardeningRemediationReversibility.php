<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

/**
 * Reversibility classification (M4.2 planning).
 *
 * Every supported proposal states reversibility explicitly.
 * Unknown never reads as safe: renderers label it plainly, and
 * nothing is marked reversible merely because an administrator
 * could probably undo it.
 */
final class HardeningRemediationReversibility
{
    public const REVERSIBLE            = 'reversible';
    public const PARTIALLY_REVERSIBLE  = 'partially_reversible';
    public const MANUAL_ROLLBACK       = 'manual_rollback';
    public const IRREVERSIBLE          = 'irreversible';
    public const UNKNOWN               = 'unknown';

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::REVERSIBLE,
            self::PARTIALLY_REVERSIBLE,
            self::MANUAL_ROLLBACK,
            self::IRREVERSIBLE,
            self::UNKNOWN,
        ];
    }

    public static function is_valid(string $reversibility): bool
    {
        return in_array($reversibility, self::all(), true);
    }

    private function __construct()
    {
    }
}
