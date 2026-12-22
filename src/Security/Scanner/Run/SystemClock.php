<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

/**
 * Production UTC-epoch clock (M5.3 foundation).
 */
final class SystemClock implements Clock
{
    public function now(): int
    {
        return time();
    }
}
