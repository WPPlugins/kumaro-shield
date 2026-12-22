<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\ScanScheduling;

/**
 * Bounded scan-lifecycle audit recorder (M5.10 observability).
 *
 * Thin guard around an injected dispatcher
 * `function(string $event, string $run_id, string $reason): void`:
 * unknown events are refused, dispatch failure is swallowed, and
 * recording never throws — audit dispatch failure must not
 * corrupt run state. Without a dispatcher the recorder is a
 * counting no-op (still observable in tests, silent in
 * production until the M2 pipeline is wired).
 */
final class ScanSchedulingAuditRecorder
{
    /**
     * @var callable|null
     */
    private $dispatch;

    /**
     * @var int
     */
    private $recorded = 0;

    /**
     * @var int
     */
    private $dropped = 0;

    /**
     * @param callable|null $dispatch
     */
    public function __construct(?callable $dispatch = null)
    {
        $this->dispatch = $dispatch;
    }

    public function record(string $event, string $run_id, string $reason): void
    {
        if (!ScanAuditEvents::is_valid($event)) {
            $this->dropped++;

            return;
        }

        if ($this->dispatch === null) {
            $this->recorded++;

            return;
        }

        try {
            call_user_func($this->dispatch, $event, $run_id, $reason);
            $this->recorded++;
        } catch (\Throwable $exception) {
            $this->dropped++;
        }
    }

    public function recorded(): int
    {
        return $this->recorded;
    }

    public function dropped(): int
    {
        return $this->dropped;
    }
}
