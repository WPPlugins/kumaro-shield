<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\ScanScheduling;

use Kumaro\Shield\Security\Scanner\Run\ContinuationScheduler;
use Kumaro\Shield\Security\Scanner\Run\ScanId;
use Kumaro\Shield\Security\Scanner\Run\ScanRunException;
use Kumaro\Shield\Security\Scanner\Run\ScheduledScanRequest;

/**
 * WordPress Cron continuation scheduler (M5.10 adapter).
 *
 * The only production ContinuationScheduler: one narrowly scoped
 * single-event hook carrying the run identifier only. WordPress
 * functions are injected for testability; production defaults
 * call wp_next_scheduled() / wp_schedule_single_event() /
 * wp_unschedule_event() when available and fail closed (report
 * absence/failure, schedule nothing phantom) when they are not.
 *
 * Duplicate prevention: schedule() checks is_scheduled() first,
 * so repeated continuation decisions converge on one pending
 * event — identical cron events can never stack up. The check
 * and the insert are not atomic under WP-Cron, which is why the
 * callback stays idempotent anyway (lease + run-state CAS refuse
 * double progression even if a duplicate ever fires).
 *
 * Timing is approximate and traffic-dependent: WordPress Cron
 * fires on visits, never exactly. The delay is a lower bound
 * ("no sooner than"), never an exact-time promise.
 */
final class WordPressCronContinuationScheduler implements ContinuationScheduler
{
    /**
     * Narrowly scoped continuation hook (machine prefix, single
     * purpose — never a generic name).
     */
    public const HOOK = 'kumaro_shield_continue_scan';

    /**
     * @var callable Checks pending state: (string $run_id): bool.
     */
    private $is_pending;

    /**
     * @var callable Creates the event: (int $timestamp, string $run_id): bool success.
     */
    private $schedule_event;

    /**
     * @var callable Removes the event: (string $run_id): void.
     */
    private $unschedule_event;

    /**
     * @var callable Current time: (): int.
     */
    private $now;

    /**
     * @param callable|null $is_pending (string $run_id): bool.
     * @param callable|null $schedule_event (int $timestamp, string $run_id): bool.
     * @param callable|null $unschedule_event (string $run_id): void.
     * @param callable|null $now (): int.
     */
    public function __construct(
        ?callable $is_pending = null,
        ?callable $schedule_event = null,
        ?callable $unschedule_event = null,
        ?callable $now = null
    ) {
        $this->is_pending = $is_pending ?? static function (string $run_id): bool {
            return function_exists('wp_next_scheduled')
                && wp_next_scheduled(self::HOOK, self::event_args($run_id)) !== false;
        };

        $this->schedule_event = $schedule_event ?? static function (int $timestamp, string $run_id): bool {
            if (!function_exists('wp_schedule_single_event')) {
                return false;
            }

            return wp_schedule_single_event($timestamp, self::HOOK, self::event_args($run_id)) !== false;
        };

        $this->unschedule_event = $unschedule_event ?? static function (string $run_id): void {
            if (!function_exists('wp_unschedule_event') || !function_exists('wp_next_scheduled')) {
                return;
            }

            $timestamp = wp_next_scheduled(self::HOOK, self::event_args($run_id));

            if ($timestamp === false) {
                return;
            }

            wp_unschedule_event((int) $timestamp, self::HOOK, self::event_args($run_id));
        };

        $this->now = $now ?? static function (): int {
            return time();
        };
    }

    public function schedule(ScheduledScanRequest $request): bool
    {
        if ($this->is_scheduled($request->run_id())) {
            return true;
        }

        try {
            $now = call_user_func($this->now);

            if (!is_int($now)) {
                return false;
            }

            $timestamp = $now + $request->delay_seconds();

            if ($timestamp < 0) {
                return false;
            }

            return (bool) call_user_func($this->schedule_event, $timestamp, $request->run_id());
        } catch (\Throwable $exception) {
            return false;
        }
    }

    public function is_scheduled(string $run_id): bool
    {
        try {
            ScanId::assert_valid($run_id);
        } catch (ScanRunException $exception) {
            return false;
        }

        try {
            return (bool) call_user_func($this->is_pending, $run_id);
        } catch (\Throwable $exception) {
            return false;
        }
    }

    public function clear(string $run_id): void
    {
        try {
            ScanId::assert_valid($run_id);
        } catch (ScanRunException $exception) {
            return;
        }

        try {
            call_user_func($this->unschedule_event, $run_id);
        } catch (\Throwable $exception) {
            // Best-effort only: correctness never relies on
            // successful unscheduling (the callback no-ops on
            // terminal runs regardless).
        }
    }

    /**
     * Remove every pending plugin continuation event (deactivation
     * path). Needs the cron registry; without WordPress it is a
     * safe no-op. Scan state itself is preserved.
     *
     * Uses wp_unschedule_hook() (whole-hook removal), NOT
     * wp_clear_scheduled_hook() with default args: the latter
     * only matches events scheduled with EMPTY args, while
     * continuation events always carry [run_id] and would
     * otherwise survive deactivation.
     *
     * @param callable|null $clear_all (): void registry wipe.
     */
    public function clear_all(?callable $clear_all = null): void
    {
        if ($clear_all !== null) {
            try {
                call_user_func($clear_all);
            } catch (\Throwable $exception) {
                // Best-effort only.
            }

            return;
        }

        if (function_exists('wp_unschedule_hook')) {
            wp_unschedule_hook(self::HOOK);
        }
    }

    /**
     * Tiny hook args: the run id only. This array IS the exact
     * `$args` value for the WordPress cron calls (each element
     * becomes one callback parameter) — it must be passed
     * directly, never wrapped again, or the callback receives
     * an array instead of the run id and the chain stalls.
     *
     * @return list<string>
     */
    public static function event_args(string $run_id): array
    {
        return [$run_id];
    }
}
