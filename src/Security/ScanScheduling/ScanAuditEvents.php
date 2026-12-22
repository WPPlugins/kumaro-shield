<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\ScanScheduling;

/**
 * Scan lifecycle audit event types (M5.10 observability).
 *
 * Significant transitions only — never per-file, never per-batch
 * noise. Emission goes through the M2 security-event pipeline via
 * an injected dispatcher owned by the bootstrap; the recorder
 * below keeps scheduling truthful when the pipeline is
 * unavailable.
 */
final class ScanAuditEvents
{
    public const SCAN_STARTED             = 'scan.started';
    public const SCAN_COMPLETED           = 'scan.completed';
    public const SCAN_PARTIAL             = 'scan.partial';
    public const SCAN_FAILED              = 'scan.failed';
    public const SCAN_CANCELLED           = 'scan.cancelled';
    public const SCAN_CONTINUATION_FAILED = 'scan.continuation_failed';

    /**
     * @return string[]
     */
    public static function all(): array
    {
        return [
            self::SCAN_STARTED,
            self::SCAN_COMPLETED,
            self::SCAN_PARTIAL,
            self::SCAN_FAILED,
            self::SCAN_CANCELLED,
            self::SCAN_CONTINUATION_FAILED,
        ];
    }

    public static function is_valid(string $event): bool
    {
        return in_array($event, self::all(), true);
    }
}
