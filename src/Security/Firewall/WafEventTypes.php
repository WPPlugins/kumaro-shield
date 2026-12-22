<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Monitor-mode WAF security-event vocabulary (M6.5).
 *
 * Exactly two narrowly justified types: one aggregated
 * observation signal and one bounded runtime-failure
 * diagnostic. There is deliberately no blocked type —
 * M6.5 cannot block, so emitting one would be a false
 * claim. Both values satisfy the M2 dotted-type shape
 * (see SecurityEventType) and reuse M2 retention,
 * sanitizing, and persistence verbatim.
 */
final class WafEventTypes
{
    /**
     * At most one per evaluated request, only when
     * observations exist. Bounded aggregate evidence.
     */
    public const OBSERVED = 'waf.observed';

    /**
     * Real internal WAF failure, bounded and sanitized.
     * Never carries stack traces, payload, or secrets.
     */
    public const RUNTIME_FAILED = 'waf.runtime_failed';

    /**
     * Shadow-block simulation signal (M6.8): the modeled
     * future enforcement chain would have denied this
     * request, but Kumaro Shield allowed it because shadow
     * mode cannot enforce. This wording is deliberate — the
     * type must never be mistaken for a real block in
     * reporting. At most one per evaluated request, only
     * when a shadow result concludes would-block.
     */
    public const SHADOW_BLOCK = 'waf.shadow_block';

    /**
     * Executed-denial signal (M6.11): Kumaro Shield actually
     * executed a request denial through the isolated
     * response adapter. This type must occur only after or
     * at the executor boundary where denial is committed —
     * never for should-block values alone, never for shadow
     * conclusions, never by default configuration. At most
     * one per denied request.
     */
    public const BLOCKED = 'waf.blocked';

    private function __construct()
    {
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::OBSERVED,
            self::RUNTIME_FAILED,
            self::SHADOW_BLOCK,
            self::BLOCKED,
        ];
    }
}
