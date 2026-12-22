<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * WAF policy-mode vocabulary (M6.4 foundation).
 *
 * Three closed modes with exact v1 semantics (see WafPolicy):
 * monitor-only recommends nothing but observation; the two
 * block-capable modes differ only in which false-positive
 * risk they tolerate, never in confidence thresholds. Only
 * MONITOR_ONLY is production-default/active.
 */
final class WafPolicyMode
{
    public const MONITOR_ONLY          = 'monitor_only';
    public const BLOCK_HIGH_CONFIDENCE = 'block_high_confidence';
    public const STRICT                = 'strict';

    /**
     * @var array<int,string>
     */
    private const ALL = [
        self::MONITOR_ONLY,
        self::BLOCK_HIGH_CONFIDENCE,
        self::STRICT,
    ];

    private function __construct()
    {
    }

    public static function is_valid(string $value): bool
    {
        return in_array($value, self::ALL, true);
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return self::ALL;
    }
}
