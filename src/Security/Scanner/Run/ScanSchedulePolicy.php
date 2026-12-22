<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

/**
 * Bounded continuation-scheduling policy (M5.10 foundation).
 *
 * Pure constants and pure helpers — no clocks, no storage, no
 * WordPress. WordPress Cron is best-effort and traffic-dependent,
 * so every delay is a lower bound ("no sooner than"), never an
 * exact-time promise. Tight zero-delay loops are refused: a paused
 * run always waits at least MIN_DELAY_SECONDS before the next
 * bounded batch, keeping shared hosting safe.
 */
final class ScanSchedulePolicy
{
    /**
     * Default continuation delay after PAUSED: one minute. Inside
     * the researched 30–120 second window — short enough that a
     * multi-batch scan completes without administrator attention,
     * long enough that a stalled site never spins.
     */
    public const DEFAULT_CONTINUATION_DELAY_SECONDS = 60;

    public const MIN_DELAY_SECONDS = 30;

    public const MAX_DELAY_SECONDS = 600;

    /**
     * Scheduler-level attempts per continuation decision. The
     * callback itself makes a single scheduling attempt (no
     * same-request retry loop); this bound governs explicit
     * recovery paths that re-offer a request.
     */
    public const MAX_SCHEDULER_ATTEMPTS = 3;

    /**
     * Backoff ceiling for recoverable contention (lease busy,
     * transient scheduler failure). Growth is capped — never
     * unbounded exponential.
     */
    public const MAX_BACKOFF_SECONDS = 600;

    /**
     * @throws ScanRunException On out-of-bound delays.
     */
    public static function assert_delay(int $delay_seconds): void
    {
        if ($delay_seconds < self::MIN_DELAY_SECONDS || $delay_seconds > self::MAX_DELAY_SECONDS) {
            throw new ScanRunException('Continuation delay is outside the scheduling bound.');
        }
    }

    /**
     * Bounded backoff for a 1-based attempt number: 60s, 120s,
     * 240s, then capped at MAX_BACKOFF_SECONDS. Pure and
     * total — attempt numbers below 1 clamp to the first step.
     */
    public static function backoff_for_attempt(int $attempt): int
    {
        $delay = 60;

        for ($step = 1; $step < $attempt; $step++) {
            $delay *= 2;

            if ($delay >= self::MAX_BACKOFF_SECONDS) {
                return self::MAX_BACKOFF_SECONDS;
            }
        }

        return $delay;
    }
}
