<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

/**
 * Opaque scan-run identifier (M5.3 foundation).
 *
 * Same mechanics as the M2 event-ID convention (128-bit CSPRNG,
 * 32 lowercase hex characters): unpredictable and
 * collision-resistant, never sequential, never request-supplied. An
 * identifier is identity, not authorization — leases and versions
 * carry authority, never the ID alone.
 */
final class ScanId
{
    public const PATTERN = '/^[0-9a-f]{32}$/';

    /**
     * @throws \Exception When the system CSPRNG fails.
     */
    public static function generate(): string
    {
        return bin2hex(random_bytes(16));
    }

    /**
     * @throws ScanRunException When the identifier is malformed.
     */
    public static function assert_valid(string $id): void
    {
        if (preg_match(self::PATTERN, $id) !== 1) {
            throw new ScanRunException('Invalid scan identifier. Expected 32 lowercase hex characters.');
        }
    }
}
