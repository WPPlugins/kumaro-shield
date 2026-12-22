<?php

declare(strict_types=1);

namespace Kumaro\Shield\Environment;

/**
 * WordPress-backed environment adapter (M1.3 foundation).
 *
 * Reads narrowly required runtime facts lazily (per call, no caching
 * layer, no constructor work): PHP_VERSION, the WordPress version
 * global, is_multisite()/is_ssl() when available, and
 * extension_loaded() for explicitly named extensions.
 *
 * Testability: an optional snapshot overrides any fact, so unit tests
 * never mutate globals. Production passes no snapshot and performs
 * zero I/O — every read is a scalar/global/boolean lookup.
 */
final class WordPressEnvironment implements Environment
{
    /**
     * @var array<string,mixed> Explicit fact overrides for testing.
     *     Supported keys: 'php_version', 'wordpress_version',
     *     'multisite', 'ssl', 'extensions' (list of present names).
     */
    private $snapshot;

    /**
     * @param array<string,mixed> $snapshot
     */
    public function __construct(array $snapshot = [])
    {
        $this->snapshot = $snapshot;
    }

    public function php_version(): string
    {
        $override = $this->snapshot['php_version'] ?? null;

        return is_string($override) ? $override : PHP_VERSION;
    }

    public function wordpress_version(): string
    {
        $override = $this->snapshot['wordpress_version'] ?? null;

        if (is_string($override)) {
            return $override;
        }

        return isset($GLOBALS['wp_version']) && is_string($GLOBALS['wp_version'])
            ? $GLOBALS['wp_version']
            : '';
    }

    public function is_multisite(): bool
    {
        if (isset($this->snapshot['multisite'])) {
            return (bool) $this->snapshot['multisite'];
        }

        return function_exists('is_multisite') ? is_multisite() : false;
    }

    public function is_ssl(): bool
    {
        if (isset($this->snapshot['ssl'])) {
            return (bool) $this->snapshot['ssl'];
        }

        return function_exists('is_ssl') ? is_ssl() : false;
    }

    public function has_php_extension(string $extension): bool
    {
        if (isset($this->snapshot['extensions']) && is_array($this->snapshot['extensions'])) {
            return in_array($extension, $this->snapshot['extensions'], true);
        }

        return extension_loaded($extension);
    }
}
