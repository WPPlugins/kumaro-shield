<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

/**
 * Finding lifecycle statuses (M5.9 foundation).
 *
 * OPEN means evidence was observed and awaits review. ACKNOWLEDGED
 * means an administrator has reviewed the finding — it does NOT
 * mean safe, false positive, resolved, or fixed. RESOLVED means a
 * later completed scan established the evidence condition is no
 * longer present (system transition only, never an admin claim
 * that the underlying condition was fixed).
 *
 * FINDING_SUPPRESSION = DEFERRED: no suppressed/muted state
 * exists in v1, so acknowledgement can never hide future
 * evidence — recurrence of identical evidence keeps the finding
 * visible with updated last-seen and occurrence counts.
 */
final class FindingStatus
{
    public const OPEN         = 'open';
    public const ACKNOWLEDGED = 'acknowledged';
    public const RESOLVED     = 'resolved';

    /**
     * @throws \InvalidArgumentException On unknown statuses.
     */
    public static function assert_valid(string $status): void
    {
        if ($status !== self::OPEN
            && $status !== self::ACKNOWLEDGED
            && $status !== self::RESOLVED) {
            throw new \InvalidArgumentException('Invalid finding status.');
        }
    }

    /**
     * Whether a direct status transition is lawful. Resolution and
     * reopening are system transitions (driven by completed-scan
     * evidence); acknowledgement is the only admin transition.
     *
     * Lawful: OPEN -> ACKNOWLEDGED, OPEN -> RESOLVED,
     * ACKNOWLEDGED -> RESOLVED, RESOLVED -> OPEN (reopening).
     * Re-acknowledging an ACKNOWLEDGED finding is idempotent and
     * handled by the repository without a state change.
     */
    public static function can_transition(string $from, string $to): bool
    {
        if ($from === self::OPEN && $to === self::ACKNOWLEDGED) {
            return true;
        }

        if ($from === self::OPEN && $to === self::RESOLVED) {
            return true;
        }

        if ($from === self::ACKNOWLEDGED && $to === self::RESOLVED) {
            return true;
        }

        if ($from === self::RESOLVED && $to === self::OPEN) {
            return true;
        }

        return false;
    }

    private function __construct()
    {
    }
}
