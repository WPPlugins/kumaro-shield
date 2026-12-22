<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Event;

/**
 * Opaque security-event identifier generation (M2.1 foundation).
 *
 * Identifiers are 128-bit values from random_bytes(), hex-encoded to
 * 32 lowercase characters. Unpredictable, collision-resistant, and
 * free of user input, sequential counters, database dependence, and
 * weak generators such as uniqid(). A CSPRNG failure propagates as
 * an exception — randomness is never silently downgraded.
 */
final class SecurityEventId
{
    /**
     * Identifier shape: 32 lowercase hex characters.
     */
    public const PATTERN = '/^[0-9a-f]{32}$/';

    /**
     * @throws \Exception When the system CSPRNG fails.
     */
    public static function generate(): string
    {
        return bin2hex(random_bytes(16));
    }

    /**
     * @throws \InvalidArgumentException When the identifier is malformed.
     */
    public static function assert_valid(string $id): void
    {
        if (preg_match(self::PATTERN, $id) !== 1) {
            throw new \InvalidArgumentException(
                'Invalid security event identifier. Expected 32 lowercase hex characters.'
            );
        }
    }
}
