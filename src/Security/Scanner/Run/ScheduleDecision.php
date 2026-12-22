<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

/**
 * Scheduler decision value (M5.10 foundation).
 *
 * The pure outcome of "should this run continue?": schedule one
 * bounded continuation, skip with a bounded reason, or report an
 * explicit scheduling failure. Reasons are bounded codes for
 * observability — never raw infrastructure messages.
 */
final class ScheduleDecision
{
    public const ACTION_SCHEDULE = 'schedule';
    public const ACTION_SKIP     = 'skip';
    public const ACTION_FAIL     = 'fail';

    public const REASON_PAUSED              = 'paused';
    public const REASON_TERMINAL            = 'terminal';
    public const REASON_CANCELLED           = 'cancelled';
    public const REASON_LEASE_BUSY          = 'lease_busy';
    public const REASON_ALREADY_SCHEDULED   = 'already_scheduled';
    public const REASON_SCHEDULER_FAILED    = 'scheduler_failed';
    public const REASON_RUN_NOT_FOUND       = 'run_not_found';
    public const REASON_INVALID_REQUEST     = 'invalid_request';
    public const REASON_CURSOR_INVALID      = 'cursor_invalid';

    /**
     * @var string
     */
    private $action;

    /**
     * @var string
     */
    private $reason;

    /**
     * @var int
     */
    private $delay_seconds;

    private function __construct(string $action, string $reason, int $delay_seconds)
    {
        $this->action        = $action;
        $this->reason        = $reason;
        $this->delay_seconds = $delay_seconds;
    }

    /**
     * @throws ScanRunException On unknown actions or reasons.
     */
    public static function create(string $action, string $reason, int $delay_seconds = 0): self
    {
        $actions = [self::ACTION_SCHEDULE, self::ACTION_SKIP, self::ACTION_FAIL];
        $reasons = [
            self::REASON_PAUSED,
            self::REASON_TERMINAL,
            self::REASON_CANCELLED,
            self::REASON_LEASE_BUSY,
            self::REASON_ALREADY_SCHEDULED,
            self::REASON_SCHEDULER_FAILED,
            self::REASON_RUN_NOT_FOUND,
            self::REASON_INVALID_REQUEST,
            self::REASON_CURSOR_INVALID,
        ];

        if (!in_array($action, $actions, true) || !in_array($reason, $reasons, true)) {
            throw new ScanRunException('Malformed schedule decision.');
        }

        if ($action === self::ACTION_SCHEDULE) {
            ScanSchedulePolicy::assert_delay($delay_seconds);
        }

        return new self($action, $reason, $delay_seconds);
    }

    public static function schedule_paused(): self
    {
        return new self(self::ACTION_SCHEDULE, self::REASON_PAUSED, ScanSchedulePolicy::DEFAULT_CONTINUATION_DELAY_SECONDS);
    }

    public function action(): string
    {
        return $this->action;
    }

    public function reason(): string
    {
        return $this->reason;
    }

    public function delay_seconds(): int
    {
        return $this->delay_seconds;
    }

    public function should_schedule(): bool
    {
        return $this->action === self::ACTION_SCHEDULE;
    }
}
