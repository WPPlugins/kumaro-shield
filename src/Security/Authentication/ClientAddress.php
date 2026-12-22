<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

/**
 * Client network-identity resolver (M3.1 trust boundary, M3.3 proxy aware).
 *
 * Default is direct REMOTE_ADDR only: proxy headers are NEVER read
 * unless the direct peer is explicitly trusted via the injected
 * TrustedProxyConfiguration. Only `X-Forwarded-For` is ever
 * consulted (never `Forwarded`, `X-Real-IP`, or provider headers);
 * when the direct peer is untrusted the header is ignored
 * completely, so spoofed headers cannot change identity.
 *
 * Trusted-peer resolution walks the bounded XFF chain from the
 * nearest hop backward (right to left), skipping explicitly trusted
 * proxies; the first valid untrusted address becomes the client.
 * Any ambiguity (missing/empty/oversized/excessive/invalid chain)
 * falls back to canonical REMOTE_ADDR — never a fabricated address
 * such as 0.0.0.0. Absent or malformed direct addresses yield the
 * explicit UNKNOWN sentinel, which enforcement never blocks.
 *
 * Returned values are validated with filter_var() and canonicalized
 * (inet_ntop(inet_pton())), covering IPv4 and IPv6 uniformly, so
 * equivalent textual forms resolve identically.
 */
final class ClientAddress
{
    /**
     * Sentinel for absent/malformed addresses. Not an IP address, so
     * it can never collide with — or be mistaken for — a real client.
     */
    public const UNKNOWN = 'unknown';

    /**
     * @var array<mixed>|null Explicit snapshot for tests; null reads live $_SERVER per call.
     */
    private $server;

    /**
     * @var TrustedProxyConfiguration Explicit trust policy; never settings/I/O.
     */
    private $trusted_proxies;

    /**
     * @param array<mixed>|null $server Explicit snapshot for tests. When
     *     omitted, the live superglobal is read on every resolve() so
     *     later normalization by other code is never missed through a
     *     stale construction-time copy.
     * @param TrustedProxyConfiguration|null $trusted_proxies Explicit trust
     *     policy. Null trusts nothing (M3.1 default: REMOTE_ADDR only).
     */
    public function __construct(?array $server = null, ?TrustedProxyConfiguration $trusted_proxies = null)
    {
        $this->server          = $server;
        $this->trusted_proxies = $trusted_proxies ?? TrustedProxyConfiguration::trust_none();
    }

    public function resolve(): string
    {
        $server = $this->server ?? $_SERVER;
        $raw    = isset($server['REMOTE_ADDR']) ? $server['REMOTE_ADDR'] : null;
        $remote = self::canonicalize($raw);

        if ($remote === null) {
            return self::UNKNOWN;
        }

        // Fundamental invariant: untrusted direct peer -> ignore
        // forwarding headers completely.
        if (!$this->trusted_proxies->is_trusted($remote)) {
            return $remote;
        }

        $forwarded = isset($server['HTTP_X_FORWARDED_FOR']) ? $server['HTTP_X_FORWARDED_FOR'] : null;

        if (!is_string($forwarded) || trim($forwarded) === '') {
            return $remote;
        }

        if (strlen($forwarded) > TrustedProxyConfiguration::MAX_XFF_LENGTH) {
            return $remote;
        }

        $segments = explode(',', $forwarded);

        if (count($segments) > TrustedProxyConfiguration::MAX_XFF_HOPS) {
            return $remote;
        }

        $hops = [];

        foreach ($segments as $segment) {
            $candidate = trim($segment);

            // Duplicate separators / empty hops make the chain
            // ambiguous: stop trusting forwarded data.
            if ($candidate === '') {
                return $remote;
            }

            $canonical = self::canonicalize($candidate);

            if ($canonical === null) {
                return $remote;
            }

            $hops[] = $canonical;
        }

        // Nearest hop backward: skip trusted proxies, first valid
        // untrusted address is the client. Attacker-prepended values
        // to the left can never override this: they sit beyond the
        // first untrusted hop only when every hop to their right is
        // trusted, in which case the infrastructure itself vouches
        // for the chain shape — otherwise we already fell back.
        for ($i = count($hops) - 1; $i >= 0; $i--) {
            if (!$this->trusted_proxies->is_trusted($hops[$i])) {
                return $hops[$i];
            }
        }

        // Every hop is a trusted proxy: nothing client-controlled to
        // claim; keep the vouched direct peer.
        return $remote;
    }

    /**
     * Canonicalize one raw address, or null when unusable.
     *
     * @param mixed $raw
     */
    private static function canonicalize($raw): ?string
    {
        if (!is_string($raw)) {
            return null;
        }

        $trimmed = trim($raw);

        if ($trimmed === '' || filter_var($trimmed, FILTER_VALIDATE_IP) === false) {
            return null;
        }

        $packed = @inet_pton($trimmed);

        if (!is_string($packed)) {
            return null;
        }

        $canonical = @inet_ntop($packed);

        return is_string($canonical) && $canonical !== '' ? $canonical : null;
    }
}
