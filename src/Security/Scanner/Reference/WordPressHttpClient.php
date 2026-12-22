<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Reference;

use Kumaro\Shield\Security\Scanner\Integrity\IntegrityException;

/**
 * WordPress HTTP transport adapter (M5.4 foundation, M5.5 second host).
 *
 * Fixed secure policy, documented choice by choice:
 * - `wp_safe_remote_get()`: fixed endpoint plus validated redirects
 *   (SSRF-safe variant; URLs are Kumaro constants plus validated
 *   identity segments, never request input, and only the two
 *   api/downloads hosts below are ever contacted — enforced again
 *   below).
 * - `sslverify => true`: TLS failures become UNAVAILABLE, never a
 *   silent plaintext retry (no `--insecure` equivalent, ever).
 * - `redirection => 0`: OBSERVED live, both checksum endpoints
 *   answer 200 directly; redirects fail closed to UNAVAILABLE
 *   rather than followed blindly (no downgrade surface).
 * - `timeout`: caller-supplied, bounded by the provider (15s:
 *   between core's 3s pageload and 30s cron budgets, documented in
 *   the provider).
 * - `user-agent`: minimal `Kumaro-Shield/1.0`. DOCUMENTED privacy
 *   decision: WordPress's default UA is `WordPress/<version>;
 *   <site-url>` — it discloses the site URL to wordpress.org on
 *   every request. Kumaro sends no site URL, no file hashes, no
 *   paths, no source. Component lookups carry only slug+version in
 *   the URL path (required); HTTP-level metadata beyond TCP/TLS is
 *   the fixed UA plus whatever a normal TLS handshake reveals.
 *   Future administrators can still filter the UA via
 *   `http_headers_useragent`.
 */
final class WordPressHttpClient implements HttpClient
{
    public const USER_AGENT = 'Kumaro-Shield/1.0';

    public const ALLOWED_HOST = 'api.wordpress.org';

    /**
     * M5.5: the official plugin-checksum endpoint lives on the
     * downloads host (DOCUMENTED in WP-CLI source, OBSERVED live).
     * Same policy as the API host — exact-match allowlist, no
     * subdomains, no scheme downgrade.
     */
    public const ALLOWED_DOWNLOADS_HOST = 'downloads.wordpress.org';

    public function get(string $url, int $timeout_seconds): HttpResponse
    {
        if ($timeout_seconds < 1 || $timeout_seconds > 120) {
            throw new IntegrityException('HTTP timeout out of bounds.');
        }

        // Pure check first: programming errors fail identically with
        // or without WordPress loaded (unit-testable). The WP API is
        // preferred when available; the bare fallback keeps the pure
        // contract outside WordPress.
        $parts = function_exists('wp_parse_url') ? wp_parse_url($url) : parse_url($url); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- FP: WP-free fallback only; wp_parse_url() is preferred whenever WordPress is loaded, and the parsed host is re-checked against the exact-match allowlist below.

        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            throw new IntegrityException('Checksum HTTP host is not allowed.');
        }

        if (!is_string($parts['scheme']) || !is_string($parts['host'])) {
            throw new IntegrityException('Checksum HTTP host is not allowed.');
        }

        if (strtolower($parts['scheme']) !== 'https' || !self::is_allowed_host($parts['host'])) {
            throw new IntegrityException('Checksum HTTP host is not allowed.');
        }

        if (!function_exists('wp_safe_remote_get')) {
            throw new IntegrityException('WordPress HTTP API is unavailable.');
        }

        $response = wp_safe_remote_get($url, self::build_request_args($timeout_seconds));

        if (is_wp_error($response)) {
            return HttpResponse::from_transport_error('http_transport_error');
        }

        $code = wp_remote_retrieve_response_code($response);

        if (!is_int($code)) {
            return HttpResponse::from_transport_error('http_bad_response');
        }

        return HttpResponse::create($code, wp_remote_retrieve_body($response), null);
    }

    /**
     * Exact-match allowlist for the two official checksum hosts
     * (pure: unit-tested without WordPress loaded).
     */
    public static function is_allowed_host(string $host): bool
    {
        $folded = strtolower($host);

        return $folded === self::ALLOWED_HOST || $folded === self::ALLOWED_DOWNLOADS_HOST;
    }

    /**
     * @return array{timeout:int, redirection:int, sslverify:bool, user-agent:string}
     *   Exact wp_safe_remote_get arguments (pure: unit-tested without
     *   WordPress loaded). The safe variant forces
     *   reject_unsafe_urls itself.
     */
    public static function build_request_args(int $timeout_seconds): array
    {
        return [
            'timeout'     => $timeout_seconds,
            'redirection' => 0,
            'sslverify'   => true,
            'user-agent'  => self::USER_AGENT,
        ];
    }
}
