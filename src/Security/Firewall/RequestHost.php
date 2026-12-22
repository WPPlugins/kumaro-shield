<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Security-sensitive Host representation (M6.2).
 *
 * Keeps three facts separate: whether a host was present at all,
 * the normalized inspection form, and whether it validated. The
 * normalized value is lowercased, has at most one trailing dot
 * removed, and keeps an explicitly validated optional port.
 * Anything else — control/CR/LF characters, overlong input,
 * malformed literals or ports, multiple values — is INVALID, a
 * bounded structural state. The raw host is never retained, so it
 * cannot be reflected into errors or logs downstream.
 */
final class RequestHost
{
    /**
     * @var bool
     */
    private $raw_present;

    /**
     * @var string Normalized host, or '' when invalid.
     */
    private $normalized;

    /**
     * @var bool
     */
    private $valid;

    private function __construct(bool $raw_present, string $normalized, bool $valid)
    {
        $this->raw_present = $raw_present;
        $this->normalized  = $normalized;
        $this->valid       = $valid;
    }

    /**
     * @param mixed $raw Untrusted Host value as seen by the server layer.
     */
    public static function from_raw($raw): self
    {
        if ($raw === null || $raw === '') {
            return new self(false, '', false);
        }

        if (!is_string($raw)) {
            // Multiple/confused host values (e.g. arrays) are present
            // but invalid; the raw shape is not retained.
            return new self(true, '', false);
        }

        if (strlen($raw) > FirewallBounds::MAX_HOST_LENGTH) {
            return new self(true, '', false);
        }

        if (preg_match('/[\x00-\x20\x7F]/', $raw) === 1) {
            return new self(true, '', false);
        }

        $candidate = strtolower($raw);

        // Strip a single trailing dot (FQDN root form).
        if (substr($candidate, -1) === '.') {
            $candidate = substr($candidate, 0, -1);
        }

        if ($candidate === '') {
            return new self(true, '', false);
        }

        // Bracketed IPv6 literal with optional port: [::1] or [::1]:443.
        if (substr($candidate, 0, 1) === '[') {
            $closing = strpos($candidate, ']');

            if ($closing === false) {
                return new self(true, '', false);
            }

            $literal = substr($candidate, 1, $closing - 1);
            $rest    = substr($candidate, $closing + 1);

            if (filter_var($literal, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
                return new self(true, '', false);
            }

            if ($rest === '') {
                return new self(true, '[' . $literal . ']', true);
            }

            $port = self::parse_port($rest);

            if ($port === null) {
                return new self(true, '', false);
            }

            return new self(true, '[' . $literal . ']:' . $port, true);
        }

        // Bare IPv6 literal without brackets carries no port.
        if (substr_count($candidate, ':') > 1) {
            if (filter_var($candidate, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
                return new self(true, '', false);
            }

            return new self(true, $candidate, true);
        }

        $host_part = $candidate;
        $port      = null;

        if (strpos($candidate, ':') !== false) {
            $parts = explode(':', $candidate);

            if (count($parts) !== 2) {
                return new self(true, '', false);
            }

            $host_part = $parts[0];
            $port      = self::parse_port(':' . $parts[1]);

            if ($port === null) {
                return new self(true, '', false);
            }
        }

        if ($host_part === '') {
            return new self(true, '', false);
        }

        // IPv4 literal.
        if (preg_match('/^[0-9.]+$/', $host_part) === 1) {
            if (filter_var($host_part, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
                return new self(true, '', false);
            }

            return new self(true, $port === null ? $host_part : $host_part . ':' . $port, true);
        }

        // DNS hostname: dot-separated labels of letters, digits, hyphens.
        if (strlen($host_part) > FirewallBounds::MAX_HOST_LENGTH) {
            return new self(true, '', false);
        }

        $labels = explode('.', $host_part);

        foreach ($labels as $label) {
            if ($label === '' || strlen($label) > 63) {
                return new self(true, '', false);
            }

            if (preg_match('/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/', $label) !== 1) {
                return new self(true, '', false);
            }
        }

        return new self(true, $port === null ? $host_part : $host_part . ':' . $port, true);
    }

    /**
     * Validate a ":port" suffix; returns the canonical port or null.
     */
    private static function parse_port(string $suffix): ?string
    {
        if (preg_match('/^:([0-9]{1,5})$/', $suffix, $matches) !== 1) {
            return null;
        }

        $port = (int) $matches[1];

        if ($port < 1 || $port > 65535) {
            return null;
        }

        return (string) $port;
    }

    public function raw_present(): bool
    {
        return $this->raw_present;
    }

    public function normalized(): string
    {
        return $this->normalized;
    }

    public function is_valid(): bool
    {
        return $this->valid;
    }
}
