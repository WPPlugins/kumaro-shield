<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Runtime;

/**
 * Retention cron lifecycle manager (M2.3 operations).
 *
 * Owns exactly one WordPress scheduled hook — never detection, never
 * generic scheduling. WordPress functions are injected for
 * testability; production defaults call wp_next_scheduled(),
 * wp_schedule_event() and wp_clear_scheduled_hook() when available,
 * and fail closed (report absence/failure, do nothing destructive)
 * when they are not.
 */
final class PruneScheduler
{
    /**
     * Internal operational hook (not extension surface, not an event bus).
     */
    public const HOOK = 'kumaro_shield_prune_security_events';

    /**
     * Retention needs no finer cadence than daily.
     */
    public const RECURRENCE = 'daily';

    /**
     * @var callable Detects an existing schedule: (): bool.
     */
    private $is_scheduled;

    /**
     * @var callable Creates the schedule: (): bool success.
     */
    private $schedule;

    /**
     * @var callable Removes the schedule: (): void.
     */
    private $unschedule;

    /**
     * @param callable|null $is_scheduled (): bool.
     * @param callable|null $schedule (): bool success.
     * @param callable|null $unschedule (): void.
     */
    public function __construct(
        ?callable $is_scheduled = null,
        ?callable $schedule = null,
        ?callable $unschedule = null
    ) {
        $this->is_scheduled = $is_scheduled ?? static function (): bool {
            return function_exists('wp_next_scheduled') && wp_next_scheduled(self::HOOK) !== false;
        };

        $this->schedule = $schedule ?? static function (): bool {
            if (!function_exists('wp_schedule_event')) {
                return false;
            }

            return wp_schedule_event(time(), self::RECURRENCE, self::HOOK) === true;
        };

        $this->unschedule = $unschedule ?? static function (): void {
            if (function_exists('wp_clear_scheduled_hook')) {
                wp_clear_scheduled_hook(self::HOOK);
            }
        };
    }

    /**
     * Ensure exactly one schedule exists. Detects the current state
     * first, so repeated activation/initialization can never stack
     * duplicate events.
     *
     * @return bool True when a schedule exists afterwards.
     */
    public function ensure_scheduled(): bool
    {
        if (call_user_func($this->is_scheduled)) {
            return true;
        }

        return (bool) call_user_func($this->schedule);
    }

    /**
     * Remove the schedule. Safe to call repeatedly and when nothing
     * is scheduled; data, schema and settings are untouched.
     */
    public function unschedule(): void
    {
        call_user_func($this->unschedule);
    }
}
