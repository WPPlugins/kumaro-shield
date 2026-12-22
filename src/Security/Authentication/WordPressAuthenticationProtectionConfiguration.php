<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

use Kumaro\Shield\Configuration\WordPressConfiguration;

/**
 * WordPress-backed authentication-protection configuration loader (M3.3).
 *
 * Reads the single `kumaro_shield_settings` option once per instance
 * (lazy + in-memory cache, matching WordPressConfiguration) and
 * interprets it through AuthenticationProtectionConfiguration — so
 * the authentication subsystem never issues raw get_option() calls
 * and never re-reads the option per check. Site-scoped by
 * construction (plain option, no Network Admin, no network-wide
 * policy). Any read trouble or corrupt payload yields known-safe
 * defaults (protection on, proxy trust off); configuration failure
 * is never conflated with enforcement-state failure.
 */
final class WordPressAuthenticationProtectionConfiguration
{
    /**
     * @var callable Option reader: (string): mixed.
     */
    private $option_reader;

    /**
     * @var AuthenticationProtectionConfiguration|null Cached interpretation.
     */
    private $cached;

    /**
     * @param callable|null $option_reader Receives the option name.
     *     Defaults to get_option() when available, empty otherwise.
     */
    public function __construct(?callable $option_reader = null)
    {
        $this->option_reader = $option_reader ?? static function (string $name) {
            return function_exists('get_option') ? get_option($name, []) : [];
        };

        $this->cached = null;
    }

    public function load(): AuthenticationProtectionConfiguration
    {
        if ($this->cached !== null) {
            return $this->cached;
        }

        try {
            $stored = call_user_func($this->option_reader, WordPressConfiguration::OPTION_NAME);
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: protection settings unreadable; using safe defaults.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); safe-defaults fallback stays visible in production.
            $this->cached = AuthenticationProtectionConfiguration::defaults();

            return $this->cached;
        }

        $this->cached = AuthenticationProtectionConfiguration::from_array($stored);

        return $this->cached;
    }
}
