<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

/**
 * Explicit trusted reverse-proxy configuration (M3.3 trust boundary).
 *
 * Default is trust-nothing: forwarding headers are ignored unless the
 * direct peer (REMOTE_ADDR) is explicitly listed here. Trust is never
 * inferred from header presence, private ranges, hostnames, DNS, or
 * downloads — only exact IPs and CIDR networks listed by the
 * administrator.
 *
 * Supported entries (strings only):
 * - exact IPv4 (e.g. `203.0.113.10`);
 * - IPv4 CIDR (e.g. `10.0.0.0/8`, prefix 1-32; `/0` rejected);
 * - exact IPv6 (e.g. `2001:db8::1`);
 * - IPv6 CIDR (e.g. `2001:db8::/32`, prefix 1-128; `/0` rejected).
 *
 * Hostnames, URLs, ports, zones (`%eth0`), and anything else are
 * invalid and never trusted. Matching uses binary semantics
 * (`inet_pton()` + prefix-bit comparison) — never regex or
 * string-prefix matching — so IPv4/IPv6 families can never
 * cross-match and equivalent textual forms resolve identically.
 *
 * Bounds (documented, attacker-header aware):
 * - at most MAX_ENTRIES trusted entries are retained;
 * - each entry at most MAX_ENTRY_LENGTH characters;
 * - X-Forwarded-For at most MAX_XFF_LENGTH characters;
 * - at most MAX_XFF_HOPS hops per header.
 */
final class TrustedProxyConfiguration
{
    /**
     * Maximum trusted-proxy entries retained (bounds stored config).
     */
    public const MAX_ENTRIES = 32;

    /**
     * Maximum characters per trusted-proxy entry.
     */
    public const MAX_ENTRY_LENGTH = 64;

    /**
     * Maximum accepted X-Forwarded-For header length in characters.
     * Longer headers fall back to direct REMOTE_ADDR (never parsed
     * unbounded).
     */
    public const MAX_XFF_LENGTH = 2048;

    /**
     * Maximum accepted forwarded hops per header. More hops fall back
     * to direct REMOTE_ADDR.
     */
    public const MAX_XFF_HOPS = 16;

    /**
     * @var array<int,string> Validated canonical entry strings.
     */
    private $entries;

    /**
     * @var array<int,array{network:string,prefix:int,bytes:int}> Parsed binary networks.
     */
    private $networks;

    /**
     * @param array<int,string> $entries Already-validated entries.
     * @param array<int,array{network:string,prefix:int,bytes:int}> $networks Parsed form.
     */
    private function __construct(array $entries, array $networks)
    {
        $this->entries  = $entries;
        $this->networks = $networks;
    }

    /**
     * Trust nothing (approved default: REMOTE_ADDR only).
     */
    public static function trust_none(): self
    {
        return new self([], []);
    }

    /**
     * Build from untrusted stored input. Never throws: non-arrays
     * yield trust-none; invalid/overlong/excess entries are dropped
     * (never trusted); at most MAX_ENTRIES valid entries retained.
     *
     * @param mixed $stored Untrusted wp_options payload.
     */
    public static function from_array($stored): self
    {
        if (!is_array($stored)) {
            return self::trust_none();
        }

        $entries  = [];
        $networks = [];

        foreach ($stored as $candidate) {
            if (count($entries) >= self::MAX_ENTRIES) {
                break;
            }

            if (!is_string($candidate)) {
                continue;
            }

            // Space/tab only: default trim() would silently
            // repair VT/NUL-padded entries into valid ones.
            $trimmed = trim($candidate, " \t");

            if ($trimmed === '' || strlen($trimmed) > self::MAX_ENTRY_LENGTH) {
                continue;
            }

            $parsed = self::parse_entry($trimmed);

            if ($parsed === null) {
                continue;
            }

            $entries[]  = $parsed['entry'];
            $networks[] = $parsed['network'];
        }

        return new self($entries, $networks);
    }

    /**
     * Strict validation for settings writes. Returns a list of
     * human-readable problems (empty when valid). Does not normalize;
     * use from_array() to build the storable form after validation.
     *
     * @param mixed $submitted Untrusted submitted value.
     * @return array<int,string>
     */
    public static function validate($submitted): array
    {
        if (!is_array($submitted)) {
            return ['Trusted proxies must be a list of IP addresses or CIDR networks.'];
        }

        $errors = [];

        if (count($submitted) > self::MAX_ENTRIES) {
            $errors[] = sprintf('At most %d trusted proxies may be configured.', self::MAX_ENTRIES);
        }

        $checked  = 0;
        $position = 0;

        foreach ($submitted as $candidate) {
            if ($checked >= self::MAX_ENTRIES + 1) {
                break;
            }

            $checked++;
            $position++;

            if (!is_string($candidate)) {
                $errors[] = 'Each trusted proxy must be a string.';

                continue;
            }

            $trimmed = trim($candidate, " \t");

            if ($trimmed === '') {
                $errors[] = 'Trusted proxy entries must not be empty.';

                continue;
            }

            if (strlen($trimmed) > self::MAX_ENTRY_LENGTH) {
                $errors[] = sprintf('Trusted proxy entry is too long (max %d characters).', self::MAX_ENTRY_LENGTH);

                continue;
            }

            // Non-lossy acceptance (CTO item 6): when WordPress is
            // loaded, an entry that sanitization would alter is
            // invalid. Raw validation below stays authoritative;
            // this layer only ever rejects more, never repairs.
            if (function_exists('sanitize_text_field')) {
                $sanitized_entry = sanitize_text_field($trimmed);

                if (trim($sanitized_entry, " \t") !== $trimmed) {
                    $errors[] = sprintf('Invalid trusted proxy entry at position %d.', $position);

                    continue;
                }
            }

            if (self::parse_entry($trimmed) === null) {
                // Safe error: position only, never the submitted bytes
                // (which may carry markup, controls, or newlines).
                $errors[] = sprintf('Invalid trusted proxy entry at position %d.', $position);
            }
        }

        return $errors;
    }

    /**
     * Validated entry strings (canonical IP form; CIDR keeps its prefix).
     *
     * @return array<int,string>
     */
    public function entries(): array
    {
        return $this->entries;
    }

    public function count(): int
    {
        return count($this->entries);
    }

    /**
     * Whether a canonical-or-raw IP belongs to any trusted network.
     * Invalid inputs never match (fail toward less trust).
     */
    public function is_trusted(string $ip): bool
    {
        if (preg_match('/[\x00-\x1F\x7F]/', $ip) === 1) {
            return false;
        }

        $packed = @inet_pton(trim($ip));

        if (!is_string($packed)) {
            return false;
        }

        $length = strlen($packed);

        foreach ($this->networks as $network) {
            if ($network['bytes'] !== $length) {
                continue;
            }

            if (self::prefix_matches($packed, $network['network'], $network['prefix'])) {
                return true;
            }
        }

        return false;
    }

    /**
     * Parse one trimmed entry. Returns null when invalid.
     *
     * @return array{entry:string,network:array{network:string,prefix:int,bytes:int}}|null
     */
    private static function parse_entry(string $trimmed): ?array
    {
        // Control bytes never reach inet_pton() (a NUL byte throws
        // ValueError there instead of returning false).
        if (preg_match('/[\x00-\x1F\x7F]/', $trimmed) === 1) {
            return null;
        }

        // One exact entry shape: no internal whitespace anywhere
        // (outer trimming is the caller's one permitted leniency).
        if (preg_match('/\s/', $trimmed) === 1) {
            return null;
        }

        if (strpos($trimmed, '/') !== false) {
            $parts = explode('/', $trimmed, 2);

            if (count($parts) !== 2) {
                return null;
            }

            $address = trim($parts[0]);
            $prefix  = trim($parts[1]);

            if ($address === '' || $prefix === '' || !ctype_digit($prefix)) {
                return null;
            }

            $packed = @inet_pton($address);

            if (!is_string($packed)) {
                return null;
            }

            $bytes = strlen($packed);

            // Bound digit length before casting (CTO-RC09-05
            // principle): prefixes above 128 are rejected by the
            // range check below without an oversized cast.
            $prefix_digits = ltrim($prefix, '0');

            if (strlen($prefix_digits) > 3) {
                return null;
            }

            $prefix_int = (int) ($prefix_digits === '' ? '0' : $prefix_digits);
            $maximum     = $bytes === 4 ? 32 : ($bytes === 16 ? 128 : 0);

            // Reject /0 (would trust everything) and out-of-range prefixes.
            if ($maximum === 0 || $prefix_int < 1 || $prefix_int > $maximum) {
                return null;
            }

            $canonical = @inet_ntop($packed);

            if (!is_string($canonical) || $canonical === '') {
                return null;
            }

            return [
                'entry'   => $canonical . '/' . $prefix_int,
                'network' => ['network' => $packed, 'prefix' => $prefix_int, 'bytes' => $bytes],
            ];
        }

        $packed = @inet_pton($trimmed);

        if (!is_string($packed)) {
            return null;
        }

        $canonical = @inet_ntop($packed);

        if (!is_string($canonical) || $canonical === '') {
            return null;
        }

        $bytes = strlen($packed);

        return [
            'entry'   => $canonical,
            'network' => [
                'network' => $packed,
                'prefix'  => $bytes === 4 ? 32 : 128,
                'bytes'   => $bytes,
            ],
        ];
    }

    private static function prefix_matches(string $address, string $network, int $prefix): bool
    {
        $full_bytes = (int) ($prefix / 8);
        $remaining  = $prefix % 8;

        if ($full_bytes > 0 && substr($address, 0, $full_bytes) !== substr($network, 0, $full_bytes)) {
            return false;
        }

        if ($remaining === 0) {
            return true;
        }

        $mask = (0xFF << (8 - $remaining)) & 0xFF;

        return (ord($address[$full_bytes]) & $mask) === (ord($network[$full_bytes]) & $mask);
    }
}
