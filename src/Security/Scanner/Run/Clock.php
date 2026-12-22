<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

/**
 * Narrow UTC-epoch clock port (M5.3 foundation).
 *
 * Leases, durations and run timestamps flow through this interface
 * so orchestration stays deterministic under a fake clock in tests.
 * Domain code never calls `time()` directly.
 */
interface Clock
{
    /**
     * Current UTC Unix timestamp in seconds.
     */
    public function now(): int;
}
