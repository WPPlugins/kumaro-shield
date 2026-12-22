<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

/**
 * Manual-start outcome (M5.10 foundation).
 *
 * Repeated manual start while an active scan exists returns the
 * existing run (BUSY_EXISTING) instead of creating a duplicate —
 * start is idempotent per scope by construction.
 */
final class ScanStartOutcome
{
    public const CREATED       = 'created';
    public const BUSY_EXISTING = 'busy_existing';

    /**
     * @var string
     */
    private $status;

    /**
     * @var ScanRun
     */
    private $run;

    private function __construct(string $status, ScanRun $run)
    {
        $this->status = $status;
        $this->run    = $run;
    }

    /**
     * @throws ScanRunException On unknown statuses.
     */
    public static function create(string $status, ScanRun $run): self
    {
        if ($status !== self::CREATED && $status !== self::BUSY_EXISTING) {
            throw new ScanRunException('Malformed scan-start outcome.');
        }

        return new self($status, $run);
    }

    public function status(): string
    {
        return $this->status;
    }

    public function run(): ScanRun
    {
        return $this->run;
    }

    public function was_created(): bool
    {
        return $this->status === self::CREATED;
    }
}
