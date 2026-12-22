<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseShadow;

/**
 * Closed shadow reason vocabulary (M7.11).
 *
 * Bounded machine codes explaining why a hypothetical
 * recommendation was made or withheld. Reasons describe
 * matched candidacy conditions and withheld grounds —
 * never payload, never identity, never raw request data.
 * Self-contained (no M7.2 vocabulary churn): the monitor
 * signal reasons stay untouched in AbuseSignalReason.
 */
final class ShadowReason
{
    public const POLICY_MONITOR_ONLY      = 'policy_monitor_only';
    public const CANDIDATE_CLASS          = 'candidate_class';
    public const CANDIDATE_BAND           = 'candidate_band';
    public const MULTI_FAMILY             = 'multi_family';
    public const TRUSTED_ANOMALY          = 'trusted_anomaly';
    public const CLASS_NOT_CANDIDATE      = 'class_not_candidate';
    public const BAND_NOT_CANDIDATE       = 'band_not_candidate';
    public const INSUFFICIENT_FAMILIES    = 'insufficient_families';
    public const ROUTE_INELIGIBLE         = 'route_ineligible';
    public const AUTHORIZATION_PASSED     = 'authorization_passed';
    public const AUTHORIZATION_FAILED     = 'authorization_failed';
    public const AUTHORIZATION_ERROR      = 'authorization_error';

    /**
     * @var array<int,string>
     */
    private const ALL = [
        self::POLICY_MONITOR_ONLY,
        self::CANDIDATE_CLASS,
        self::CANDIDATE_BAND,
        self::MULTI_FAMILY,
        self::TRUSTED_ANOMALY,
        self::CLASS_NOT_CANDIDATE,
        self::BAND_NOT_CANDIDATE,
        self::INSUFFICIENT_FAMILIES,
        self::ROUTE_INELIGIBLE,
        self::AUTHORIZATION_PASSED,
        self::AUTHORIZATION_FAILED,
        self::AUTHORIZATION_ERROR,
    ];

    /**
     * Maximum reason codes carried by any decision or result.
     */
    public const MAX_REASONS = 8;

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
}
