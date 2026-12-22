<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Deterministic base route classifier (M6.2).
 *
 * Classifies from server-known signals only (script name, path
 * prefixes, loopback addresses) — never from client claims, and
 * never WEBHOOK by URL substring. The base class is deliberately
 * conservative: resolved WordPress routing arrives later through
 * RequestContext::with_route_class() enrichment rather than being
 * guessed before routing exists.
 *
 * Loopback is request context, not authorization: a loopback
 * source is reported as LOOPBACK shape but trusted for nothing.
 */
final class RouteClassifier
{
    private function __construct()
    {
    }

    /**
     * @param array<mixed,mixed> $server Bounded server snapshot (keys
     *     SCRIPT_NAME, SERVER_ADDR are read; anything else ignored).
     */
    public static function base_class(string $normalized_path, array $server, string $remote_identity): string
    {
        $script = '';

        if (isset($server['SCRIPT_NAME']) && is_string($server['SCRIPT_NAME'])) {
            $script = strtolower(basename($server['SCRIPT_NAME']));
        }

        if ($script === 'xmlrpc.php') {
            return RouteClass::XMLRPC;
        }

        if ($script === 'wp-login.php') {
            return RouteClass::LOGIN;
        }

        if ($script === 'admin-ajax.php') {
            return RouteClass::AJAX;
        }

        if ($script === 'wp-cron.php') {
            return RouteClass::CRON;
        }

        if (strpos($normalized_path, '/wp-json/') === 0 || $normalized_path === '/wp-json') {
            return RouteClass::REST;
        }

        if (strpos($normalized_path, '/wp-admin/') === 0 || $normalized_path === '/wp-admin') {
            return RouteClass::WP_ADMIN;
        }

        if (strpos($normalized_path, '/wp-login.php') === 0) {
            return RouteClass::LOGIN;
        }

        if (strpos($normalized_path, '/xmlrpc.php') === 0) {
            return RouteClass::XMLRPC;
        }

        if (self::is_loopback($remote_identity, $server)) {
            return RouteClass::LOOPBACK;
        }

        if ($normalized_path === '' || $normalized_path === '/') {
            return RouteClass::FRONTEND;
        }

        return RouteClass::OTHER;
    }

    /**
     * @param array<mixed,mixed> $server
     */
    private static function is_loopback(string $remote_identity, array $server): bool
    {
        if ($remote_identity === 'unknown' || $remote_identity === '') {
            return false;
        }

        if ($remote_identity === '127.0.0.1' || $remote_identity === '::1') {
            return true;
        }

        if (strpos($remote_identity, '127.') === 0 && filter_var($remote_identity, FILTER_VALIDATE_IP) !== false) {
            return true;
        }

        if (isset($server['SERVER_ADDR']) && is_string($server['SERVER_ADDR']) && $server['SERVER_ADDR'] !== '') {
            return $remote_identity === $server['SERVER_ADDR'];
        }

        return false;
    }
}
