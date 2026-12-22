<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

/**
 * Continuation-callback outcome (M5.10 foundation).
 *
 * One bounded cron invocation produces exactly one of these:
 * the run progressed by one batch (paused → continuation
 * scheduled, or terminal → pending event cleared best-effort),
 * the callback safely did nothing (terminal, cancelled, busy,
 * stale, unknown), the request was invalid, or scheduling itself
 * failed explicitly (run stays PAUSED for manual recovery — never
 * a false success claim).
 */
final class ContinuationOutcome
{
    public const PROGRESSED_PAUSED   = 'progressed_paused';
    public const PROGRESSED_TERMINAL = 'progressed_terminal';
    public const NOOP_TERMINAL       = 'noop_terminal';
    public const NOOP_CANCELLED      = 'noop_cancelled';
    public const NOOP_BUSY           = 'noop_busy';
    public const NOOP_UNKNOWN        = 'noop_unknown';
    public const INVALID             = 'invalid';
    public const SCHEDULER_FAILED    = 'scheduler_failed';
    public const RUN_FAILED          = 'run_failed';

    /**
     * @var string
     */
    private $status;

    /**
     * @var string
     */
    private $run_id;

    /**
     * @var string
     */
    private $run_status;

    /**
     * @var string
     */
    private $reason;

    /**
     * @var bool
     */
    private $continuation_pending;

    private function __construct(string $status, string $run_id, string $run_status, string $reason, bool $continuation_pending)
    {
        $this->status               = $status;
        $this->run_id               = $run_id;
        $this->run_status           = $run_status;
        $this->reason               = $reason;
        $this->continuation_pending = $continuation_pending;
    }

    /**
     * @throws ScanRunException On unknown statuses.
     */
    public static function create(string $status, string $run_id, string $run_status, string $reason, bool $continuation_pending): self
    {
        $known = [
            self::PROGRESSED_PAUSED,
            self::PROGRESSED_TERMINAL,
            self::NOOP_TERMINAL,
            self::NOOP_CANCELLED,
            self::NOOP_BUSY,
            self::NOOP_UNKNOWN,
            self::INVALID,
            self::SCHEDULER_FAILED,
            self::RUN_FAILED,
        ];

        if (!in_array($status, $known, true)) {
            throw new ScanRunException('Malformed continuation outcome.');
        }

        return new self($status, $run_id, $run_status, $reason, $continuation_pending);
    }

    public function status(): string
    {
        return $this->status;
    }

    public function run_id(): string
    {
        return $this->run_id;
    }

    public function run_status(): string
    {
        return $this->run_status;
    }

    public function reason(): string
    {
        return $this->reason;
    }

    public function continuation_pending(): bool
    {
        return $this->continuation_pending;
    }

    public function did_progress(): bool
    {
        return $this->status === self::PROGRESSED_PAUSED
            || $this->status === self::PROGRESSED_TERMINAL
            || $this->status === self::RUN_FAILED;
    }
}
