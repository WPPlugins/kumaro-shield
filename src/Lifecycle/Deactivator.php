<?php

declare(strict_types=1);

namespace Kumaro\Shield\Lifecycle;

use Kumaro\Shield\Security\Runtime\PruneScheduler;
use Kumaro\Shield\Security\ScanScheduling\WordPressCronContinuationScheduler;

/**
 * Handles plugin deactivation (minimal by design).
 *
 * Core principle: deactivation must NEVER delete user configuration or
 * security history. No data removal, no uninstall behavior, no remote
 * API calls. Cleanup policy (if any) belongs to uninstall.php and to a
 * formally specified future milestone — not to deactivation.
 *
 * The single exception is operational scheduling: the retention prune
 * cron event and any pending scan-continuation events are unscheduled
 * (safe to repeat, safe when absent), while the event table, scan-run
 * table, schema markers and settings are all preserved. Paused scans
 * stay inspectable in storage and resume only via explicit manual or
 * server-cron recovery after reactivation — never automatically.
 * Deactivation and uninstall remain distinct.
 */
final class Deactivator
{
    /**
     * Deactivation entry point, invoked by WordPress via register_deactivation_hook().
     *
     * Unschedules retention pruning and scan continuations only.
     * Without a WordPress runtime the schedulers degrade to safe
     * no-ops.
     */
    public static function deactivate(): void
    {
        (new PruneScheduler())->unschedule();
        (new WordPressCronContinuationScheduler())->clear_all();
    }
}
