<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Sensitive-parameter-name policy (M6.3 foundation).
 *
 * Values keyed by these names are withheld from the generic
 * inspection surface entirely (default to unavailable): no rule
 * in the M6.3 set has a security justification for reading
 * credentials, tokens, or payment-adjacent values, and evidence
 * strength never requires them. Matching is case-insensitive
 * substring over a curated fragment list; over-withholding of
 * exotic benign names (e.g. a "compass" parameter) is accepted
 * over leakage, mirroring the M2 sanitizer discipline. The list
 * lives in this namespace deliberately — the surface must not
 * reach across module boundaries to borrow it.
 */
final class SensitiveKeyPolicy
{
    /**
     * @var array<int,string> Lowercase sensitive-key fragments.
     */
    private static $fragments = [
        'password',
        'passwd',
        'pwd',
        'pass',
        'token',
        'secret',
        'authorization',
        'cookie',
        'api_key',
        'apikey',
        'nonce',
        'session',
        'card',
        'cvv',
        'ssn',
    ];

    private function __construct()
    {
    }

    /**
     * Whether values under this key name must be withheld from
     * generic rule inspection.
     *
     * @param mixed $key Untrusted key name candidate.
     */
    public static function is_sensitive($key): bool
    {
        if (!is_string($key) || $key === '') {
            return false;
        }

        $lower = strtolower($key);

        foreach (self::$fragments as $fragment) {
            if (strpos($lower, $fragment) !== false) {
                return true;
            }
        }

        return false;
    }
}
