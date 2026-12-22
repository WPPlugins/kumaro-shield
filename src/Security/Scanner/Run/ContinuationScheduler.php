<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

/**
 * Continuation-scheduler port (M5.10 foundation).
 *
 * Orchestration-only seam between the domain continuation service
 * and whatever schedules the next PHP request (WordPress Cron
 * today, server cron / WP-CLI tomorrow). The domain decides; the
 * adapter schedules. No domain file may call WordPress scheduling
 * functions directly — they live behind this interface in the
 * adapter, which is injected for testability.
 */
interface ContinuationScheduler
{
    /**
     * Request one continuation for a paused run. Must be
     * duplicate-safe: when an equivalent continuation is already
     * pending, report success without queueing another event.
     *
     * @return bool True when a continuation is (or already is)
     *   pending afterwards; false when scheduling failed.
     */
    public function schedule(ScheduledScanRequest $request): bool;

    /**
     * Whether an equivalent continuation event is already pending.
     */
    public function is_scheduled(string $run_id): bool;

    /**
     * Best-effort removal of a pending continuation (cancellation
     * path). Correctness never relies on this succeeding: the
     * callback no-ops on terminal runs regardless.
     */
    public function clear(string $run_id): void;
}
