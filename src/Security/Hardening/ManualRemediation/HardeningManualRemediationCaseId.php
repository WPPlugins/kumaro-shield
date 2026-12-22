<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\ManualRemediation;

/**
 * Opaque manual-remediation case identifier (M4.7 tracking).
 *
 * Dedicated operational identity in the spirit of the M2.1
 * event, M4.4 journal, and M4.6 resolution identifiers:
 * 128-bit values from random_bytes(), hex-encoded to 32
 * lowercase characters. Unpredictable and
 * collision-resistant, with no sequential meaning; the
 * internal numeric database key is never the operational
 * identity. A CSPRNG failure propagates instead of
 * silently downgrading randomness.
 */
final class HardeningManualRemediationCaseId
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
                'Invalid hardening manual remediation case identifier. Expected 32 lowercase hex characters.'
            );
        }
    }
}
