<?php

declare(strict_types=1);

namespace Kumaro\Shield\Configuration;

/**
 * WordPress-backed configuration adapter (M1.2 foundation).
 *
 * Reads a single coherently-namespaced option instead of dozens of
 * unrelated WordPress options. The option is loaded lazily on first
 * access and cached in memory, so constructing this adapter — and any
 * bootstrap path that does so — performs zero database queries.
 *
 * Option strategy: the M1.1 version marker (`kumaro_shield_version`)
 * is intentionally left untouched; version tracking and plugin
 * settings serve different purposes. No settings are populated in
 * M1.2 because no persistent setting is required yet — the
 * abstraction exists so future modules have a typed boundary.
 * A non-array or corrupt stored value is treated as empty settings
 * (safe defaults) rather than causing a fatal.
 */
final class WordPressConfiguration implements Configuration
{
    /**
     * Canonical settings option name. Autoload-disabled on write
     * (see Activator conventions) so idle requests never pay for it.
     */
    public const OPTION_NAME = 'kumaro_shield_settings';

    /**
     * @var callable Option reader; always set by the constructor.
     */
    private $option_reader;

    /**
     * @var array<string,mixed>|null Lazy-loaded settings; null until first read.
     */
    private $settings;

    /**
     * @param callable|null $option_reader Receives the option name and
     *     returns the stored value. Defaults to get_option() when
     *     available, empty settings otherwise.
     */
    public function __construct(?callable $option_reader = null)
    {
        $this->option_reader = $option_reader ?? static function (string $name) {
            return function_exists('get_option') ? get_option($name, []) : [];
        };

        $this->settings = null;
    }

    /**
     * @param mixed $default
     * @return mixed
     */
    public function get(string $key, $default = null)
    {
        $settings = $this->settings();

        return array_key_exists($key, $settings) ? $settings[$key] : $default;
    }

    public function has(string $key): bool
    {
        return array_key_exists($key, $this->settings());
    }

    /**
     * Load (once) and normalize the settings array.
     *
     * Keys are normalized to strings so the array honors its
     * array<string,mixed> contract even when storage (or a filter)
     * yields integer keys.
     *
     * @return array<string,mixed>
     */
    private function settings(): array
    {
        if ($this->settings === null) {
            $stored   = call_user_func($this->option_reader, self::OPTION_NAME);
            $settings = [];

            if (is_array($stored)) {
                foreach ($stored as $key => $value) {
                    $settings[(string) $key] = $value;
                }
            }

            $this->settings = $settings;
        }

        return $this->settings;
    }
}
