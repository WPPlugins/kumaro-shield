<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Production wall-clock adapter (M7.2).
 *
 * The single sanctioned container of direct time() access in
 * M7 domain code. Guards against negative/far-future values
 * so a broken clock degrades to the epoch bound instead of
 * producing negative windows.
 */
final class SystemClock implements AbuseClock
{
    public function now(): int
    {
        $now = time();

        if ($now > AbuseWindow::MAX_TIMESTAMP) {
            return AbuseWindow::MAX_TIMESTAMP;
        }

        return $now;
    }
}
