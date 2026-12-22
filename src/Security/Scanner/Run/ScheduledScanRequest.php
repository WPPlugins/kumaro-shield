<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

/**
 * Continuation scheduling request (M5.10 foundation).
 *
 * Deliberately tiny: the run identifier only, plus a bounded delay.
 * The repository reloads authoritative state (cursor, lease, version)
 * inside the callback — cron args never carry cursor/state blobs, so
 * there is nothing to tamper with, nothing unbounded to serialize,
 * and no cursor/path state exposed through public hook args.
 */
final class ScheduledScanRequest
{
    /**
     * @var string
     */
    private $run_id;

    /**
     * @var int
     */
    private $delay_seconds;

    private function __construct(string $run_id, int $delay_seconds)
    {
        $this->run_id        = $run_id;
        $this->delay_seconds = $delay_seconds;
    }

    /**
     * @throws ScanRunException On malformed identifiers or out-of-bound delays.
     */
    public static function create(string $run_id, int $delay_seconds): self
    {
        ScanId::assert_valid($run_id);
        ScanSchedulePolicy::assert_delay($delay_seconds);

        return new self($run_id, $delay_seconds);
    }

    public function run_id(): string
    {
        return $this->run_id;
    }

    public function delay_seconds(): int
    {
        return $this->delay_seconds;
    }
}
