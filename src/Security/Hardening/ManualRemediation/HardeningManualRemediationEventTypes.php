<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\ManualRemediation;

/**
 * Manual-remediation audit event types (M4.7).
 *
 * Emitted only after a durable case exists or a durable
 * transition persisted — never for views, denials, stale
 * submissions, rejected transitions, or failed fresh
 * verifications.
 */
final class HardeningManualRemediationEventTypes
{
    public const REMEDIATION_OPENED            = 'hardening.manual_remediation_opened';
    public const REMEDIATION_IN_PROGRESS      = 'hardening.manual_remediation_in_progress';
    public const REMEDIATION_VERIFIED_RESOLVED = 'hardening.manual_remediation_verified_resolved';
    public const REMEDIATION_CLOSED_NO_CHANGE = 'hardening.manual_remediation_closed_no_change';

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::REMEDIATION_OPENED,
            self::REMEDIATION_IN_PROGRESS,
            self::REMEDIATION_VERIFIED_RESOLVED,
            self::REMEDIATION_CLOSED_NO_CHANGE,
        ];
    }

    private function __construct()
    {
    }
}
