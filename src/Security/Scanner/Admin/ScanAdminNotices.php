<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Admin;

/**
 * Fixed scan notice strings (WP1-A scan administration).
 *
 * Every controller outcome maps to a predetermined message —
 * no request values, run IDs, or exception text ever reach
 * the admin notice. Unknown codes fall back to a generic
 * failure string rather than dumping the code.
 */
final class ScanAdminNotices
{
    /**
     * @var array<string,string>
     */
    private const MESSAGES = [
        'scan-started'           => 'Scan started. Progress appears below as scan batches complete.',
        'scan-already-running'   => 'A scan is already running. Only one scan runs at a time.',
        'scan-unavailable'       => 'A scan cannot start right now: the site files are not readable.',
        'scan-schedule-failed'   => 'The scan was recorded but its first batch could not be scheduled. Use Resume scan to retry.',
        'scan-resumed'           => 'Scan continuation scheduled. Progress appears below as scan batches complete.',
        'scan-nothing-to-resume' => 'There is no paused or queued scan to resume.',
        'scan-already-finished'  => 'The scan already finished; its outcome is shown below.',
        'scan-cancelled'         => 'The scan was cancelled safely. Completed batches keep their recorded findings.',
        'scan-cancel-failed'     => 'The scan could not be cancelled. It may already have finished.',
        'scan-invalid'           => 'That scan request was not recognized.',
        'scan-not-allowed'       => 'You are not allowed to manage scans.',
        'scan-nonce-invalid'     => 'The scan request expired. Please try again.',
        'finding-acknowledged'   => 'Finding acknowledged and recorded.',
        'finding-ack-failed'     => 'The finding could not be acknowledged. Please try again.',
        'finding-invalid'        => 'That finding request was not recognized.',
        'action-failed'          => 'The scan action could not be completed.',
    ];

    public static function message(string $code): ?string
    {
        return array_key_exists($code, self::MESSAGES) ? self::MESSAGES[$code] : null;
    }

    public static function fallback(): string
    {
        return self::MESSAGES['action-failed'];
    }

    private function __construct()
    {
    }
}
