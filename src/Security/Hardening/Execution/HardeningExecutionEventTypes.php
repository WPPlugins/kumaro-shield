<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

/**
 * Hardening execution audit event types (M4.3 safety).
 *
 * Emitted only when a mutation was actually attempted — never
 * for plan views, denied requests, or guarded refusals.
 */
final class HardeningExecutionEventTypes
{
    public const REMEDIATION_APPLIED         = 'hardening.remediation_applied';
    public const REMEDIATION_FAILED          = 'hardening.remediation_failed';
    public const REMEDIATION_ROLLED_BACK     = 'hardening.remediation_rolled_back';
    public const REMEDIATION_ROLLBACK_FAILED = 'hardening.remediation_rollback_failed';

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::REMEDIATION_APPLIED,
            self::REMEDIATION_FAILED,
            self::REMEDIATION_ROLLED_BACK,
            self::REMEDIATION_ROLLBACK_FAILED,
        ];
    }

    private function __construct()
    {
    }
}
