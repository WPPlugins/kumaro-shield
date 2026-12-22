<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Injectable clock abstraction for M7 state (M7.2).
 *
 * Seconds resolution is sufficient everywhere: window
 * buckets align to epoch multiples and no correctness may
 * depend on sub-second precision. Domain logic must take
 * time through this interface so classification, bucketing,
 * and expiry stay deterministic in tests.
 */
interface AbuseClock
{
    /**
     * Current UTC Unix timestamp in whole seconds (>= 0).
     */
    public function now(): int;
}
