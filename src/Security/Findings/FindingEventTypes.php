<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

/**
 * Finding audit event types (M5.9 foundation).
 *
 * Emitted only for durable review transitions — acknowledge,
 * reopen, resolve — never for scan recurrence (recording the
 * same evidence again is not review activity and must not
 * flood the event log), never for views, denials, or rejected
 * transitions.
 */
final class FindingEventTypes
{
    public const FINDING_ACKNOWLEDGED = 'finding.acknowledged';
    public const FINDING_REOPENED    = 'finding.reopened';
    public const FINDING_RESOLVED    = 'finding.resolved';

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::FINDING_ACKNOWLEDGED,
            self::FINDING_REOPENED,
            self::FINDING_RESOLVED,
        ];
    }

    private function __construct()
    {
    }
}
