<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

/**
 * Typed authentication-protection configuration (M3.3 controls).
 *
 * Immutable value object: validated once at the composition boundary,
 * then read (never re-read per check) through typed accessors. Raw
 * `get_option()` access stays isolated in the WordPress adapter; this
 * class only interprets untrusted array/scalar payloads with
 * deterministic per-field fallback to the approved M3.2/M3.2A
 * defaults. No generic settings framework, no service locator, no
 * mutable globals.
 *
 * Defaults (M3.2 preserved when nothing is configured):
 * threshold 5, window 900s, tiers [300,900,3600]s, quiet 86400s,
 * protection enabled, no trusted proxies (REMOTE_ADDR only).
 *
 * Bounds (conservative; an administrator must not accidentally
 * configure effectively permanent denial):
 * - threshold: 2-20 (rejects 0/1/huge/floats/strings/arrays);
 * - window: 60-3600s;
 * - each lockout tier: 60-86400s and tier0 <= tier1 <= tier2;
 * - quiet: 3600-2592000s (1h-30d);
 * - trusted proxies: at most 32 entries (see TrustedProxyConfiguration).
 *
 * Invalid fields fall back to their individual defaults at runtime
 * (fail toward known-safe protection: enabled stays on, proxy trust
 * stays off). Settings writes use validate() first and persist
 * nothing unless the whole submission is valid (atomic).
 */
final class AuthenticationProtectionConfiguration
{
    public const DEFAULT_ENABLED = true;

    public const DEFAULT_FAILURE_THRESHOLD = 5;
    public const MIN_FAILURE_THRESHOLD     = 2;
    public const MAX_FAILURE_THRESHOLD     = 20;

    public const DEFAULT_OBSERVATION_WINDOW_SECONDS = 900;
    public const MIN_OBSERVATION_WINDOW_SECONDS     = 60;
    public const MAX_OBSERVATION_WINDOW_SECONDS     = 3600;

    /**
     * @var array<int,int>
     */
    public const DEFAULT_LOCKOUT_DURATIONS = [300, 900, 3600];

    public const MIN_LOCKOUT_SECONDS = 60;
    public const MAX_LOCKOUT_SECONDS = 86400;

    public const DEFAULT_QUIET_PERIOD_SECONDS = 86400;
    public const MIN_QUIET_PERIOD_SECONDS     = 3600;
    public const MAX_QUIET_PERIOD_SECONDS     = 2592000;

    /**
     * @var bool
     */
    private $enabled;

    /**
     * @var int
     */
    private $failure_threshold;

    /**
     * @var int
     */
    private $observation_window_seconds;

    /**
     * @var array<int,int>
     */
    private $lockout_durations;

    /**
     * @var int
     */
    private $quiet_period_seconds;

    /**
     * @var TrustedProxyConfiguration
     */
    private $trusted_proxies;

    /**
     * @param array<int,int> $lockout_durations Exactly three validated durations.
     */
    private function __construct(
        bool $enabled,
        int $failure_threshold,
        int $observation_window_seconds,
        array $lockout_durations,
        int $quiet_period_seconds,
        TrustedProxyConfiguration $trusted_proxies
    ) {
        $this->enabled                    = $enabled;
        $this->failure_threshold          = $failure_threshold;
        $this->observation_window_seconds = $observation_window_seconds;
        $this->lockout_durations          = $lockout_durations;
        $this->quiet_period_seconds       = $quiet_period_seconds;
        $this->trusted_proxies            = $trusted_proxies;
    }

    public static function defaults(): self
    {
        return new self(
            self::DEFAULT_ENABLED,
            self::DEFAULT_FAILURE_THRESHOLD,
            self::DEFAULT_OBSERVATION_WINDOW_SECONDS,
            self::DEFAULT_LOCKOUT_DURATIONS,
            self::DEFAULT_QUIET_PERIOD_SECONDS,
            TrustedProxyConfiguration::trust_none()
        );
    }

    /**
     * Build from untrusted stored input. Never throws: missing,
     * mistyped, or out-of-range fields fall back to their defaults.
     * Non-array payloads yield full defaults.
     *
     * @param mixed $stored Untrusted wp_options payload.
     */
    public static function from_array($stored): self
    {
        $defaults = self::defaults();

        if (!is_array($stored)) {
            return $defaults;
        }

        return new self(
            self::coerce_enabled(isset($stored['enabled']) ? $stored['enabled'] : $defaults->enabled()),
            self::coerce_threshold(isset($stored['failure_threshold']) ? $stored['failure_threshold'] : $defaults->failure_threshold()),
            self::coerce_window(isset($stored['observation_window']) ? $stored['observation_window'] : $defaults->observation_window_seconds()),
            self::coerce_durations(
                isset($stored['lockout_durations']) ? $stored['lockout_durations'] : $defaults->lockout_durations(),
                $defaults->lockout_durations()
            ),
            self::coerce_quiet(
                isset($stored['escalation_quiet_period']) ? $stored['escalation_quiet_period'] : $defaults->escalation_quiet_period_seconds()
            ),
            isset($stored['trusted_proxies'])
                ? TrustedProxyConfiguration::from_array($stored['trusted_proxies'])
                : $defaults->trusted_proxies()
        );
    }

    /**
     * Strict validation for settings writes. Empty array means valid.
     * Reports every problem (types, bounds, monotonic tiers, proxy
     * entries) so the UI can refuse the whole submission atomically.
     *
     * @param mixed $submitted Untrusted submitted values.
     * @return array<int,string>
     */
    public static function validate($submitted): array
    {
        $errors = [];

        if (!is_array($submitted)) {
            return ['Protection settings must be a configuration array.'];
        }

        if (array_key_exists('enabled', $submitted) && !self::is_enabled_value($submitted['enabled'])) {
            $errors[] = 'Enable flag must be a boolean.';
        }

        if (array_key_exists('failure_threshold', $submitted)) {
            $threshold = $submitted['failure_threshold'];

            if (!is_int($threshold)) {
                $errors[] = 'Failure threshold must be an integer.';
            } elseif ($threshold < self::MIN_FAILURE_THRESHOLD || $threshold > self::MAX_FAILURE_THRESHOLD) {
                $errors[] = sprintf(
                    'Failure threshold must be between %d and %d.',
                    self::MIN_FAILURE_THRESHOLD,
                    self::MAX_FAILURE_THRESHOLD
                );
            }
        }

        if (array_key_exists('observation_window', $submitted)) {
            $window = $submitted['observation_window'];

            if (!is_int($window)) {
                $errors[] = 'Observation window must be an integer number of seconds.';
            } elseif ($window < self::MIN_OBSERVATION_WINDOW_SECONDS || $window > self::MAX_OBSERVATION_WINDOW_SECONDS) {
                $errors[] = sprintf(
                    'Observation window must be between %d and %d seconds.',
                    self::MIN_OBSERVATION_WINDOW_SECONDS,
                    self::MAX_OBSERVATION_WINDOW_SECONDS
                );
            }
        }

        if (array_key_exists('lockout_durations', $submitted)) {
            $durations = $submitted['lockout_durations'];

            if (!is_array($durations) || count($durations) !== 3) {
                $errors[] = 'Lockout durations must be exactly three tier values.';
            } else {
                $values = array_values($durations);
                $valid  = true;

                foreach ($values as $duration) {
                    if (!is_int($duration)) {
                        $errors[] = 'Each lockout duration must be an integer number of seconds.';
                        $valid    = false;

                        break;
                    }

                    if ($duration < self::MIN_LOCKOUT_SECONDS || $duration > self::MAX_LOCKOUT_SECONDS) {
                        $errors[] = sprintf(
                            'Each lockout duration must be between %d and %d seconds.',
                            self::MIN_LOCKOUT_SECONDS,
                            self::MAX_LOCKOUT_SECONDS
                        );
                        $valid    = false;

                        break;
                    }
                }

                if ($valid && ($values[0] > $values[1] || $values[1] > $values[2])) {
                    $errors[] = 'Lockout tiers must be non-decreasing (base <= escalated <= maximum).';
                }
            }
        }

        if (array_key_exists('escalation_quiet_period', $submitted)) {
            $quiet = $submitted['escalation_quiet_period'];

            if (!is_int($quiet)) {
                $errors[] = 'Escalation quiet period must be an integer number of seconds.';
            } elseif ($quiet < self::MIN_QUIET_PERIOD_SECONDS || $quiet > self::MAX_QUIET_PERIOD_SECONDS) {
                $errors[] = sprintf(
                    'Escalation quiet period must be between %d and %d seconds.',
                    self::MIN_QUIET_PERIOD_SECONDS,
                    self::MAX_QUIET_PERIOD_SECONDS
                );
            }
        }

        if (array_key_exists('trusted_proxies', $submitted)) {
            foreach (TrustedProxyConfiguration::validate($submitted['trusted_proxies']) as $proxy_error) {
                $errors[] = $proxy_error;
            }
        }

        return $errors;
    }

    public function enabled(): bool
    {
        return $this->enabled;
    }

    public function failure_threshold(): int
    {
        return $this->failure_threshold;
    }

    public function observation_window_seconds(): int
    {
        return $this->observation_window_seconds;
    }

    /**
     * @return array<int,int> Exactly [tier0, tier1, tier2].
     */
    public function lockout_durations(): array
    {
        return $this->lockout_durations;
    }

    public function escalation_quiet_period_seconds(): int
    {
        return $this->quiet_period_seconds;
    }

    public function trusted_proxies(): TrustedProxyConfiguration
    {
        return $this->trusted_proxies;
    }

    /**
     * Serializable form for the single kumaro_shield_settings option:
     * scalars and plain arrays only, never objects.
     *
     * @return array<string,mixed>
     */
    public function to_array(): array
    {
        return [
            'enabled'                 => $this->enabled,
            'failure_threshold'       => $this->failure_threshold,
            'observation_window'      => $this->observation_window_seconds,
            'lockout_durations'       => $this->lockout_durations,
            'escalation_quiet_period' => $this->quiet_period_seconds,
            'trusted_proxies'         => $this->trusted_proxies->entries(),
        ];
    }

    /**
     * @param mixed $value
     */
    private static function is_enabled_value($value): bool
    {
        return is_bool($value);
    }

    /**
     * @param mixed $value
     */
    private static function coerce_enabled($value): bool
    {
        // Fail toward protection staying on: only an explicit false
        // disables; anything malformed keeps the safe default (true).
        if (is_bool($value)) {
            return $value;
        }

        return self::DEFAULT_ENABLED;
    }

    /**
     * @param mixed $value
     */
    private static function coerce_threshold($value): int
    {
        if (!is_int($value)) {
            return self::DEFAULT_FAILURE_THRESHOLD;
        }

        if ($value < self::MIN_FAILURE_THRESHOLD || $value > self::MAX_FAILURE_THRESHOLD) {
            return self::DEFAULT_FAILURE_THRESHOLD;
        }

        return $value;
    }

    /**
     * @param mixed $value
     */
    private static function coerce_window($value): int
    {
        if (!is_int($value)) {
            return self::DEFAULT_OBSERVATION_WINDOW_SECONDS;
        }

        if ($value < self::MIN_OBSERVATION_WINDOW_SECONDS || $value > self::MAX_OBSERVATION_WINDOW_SECONDS) {
            return self::DEFAULT_OBSERVATION_WINDOW_SECONDS;
        }

        return $value;
    }

    /**
     * @param mixed $value
     * @param array<int,int> $fallback
     * @return array<int,int>
     */
    private static function coerce_durations($value, array $fallback): array
    {
        if (!is_array($value) || count($value) !== 3) {
            return $fallback;
        }

        $values = array_values($value);

        foreach ($values as $duration) {
            if (!is_int($duration)) {
                return $fallback;
            }

            if ($duration < self::MIN_LOCKOUT_SECONDS || $duration > self::MAX_LOCKOUT_SECONDS) {
                return $fallback;
            }
        }

        if ($values[0] > $values[1] || $values[1] > $values[2]) {
            return $fallback;
        }

        return [$values[0], $values[1], $values[2]];
    }

    /**
     * @param mixed $value
     */
    private static function coerce_quiet($value): int
    {
        if (!is_int($value)) {
            return self::DEFAULT_QUIET_PERIOD_SECONDS;
        }

        if ($value < self::MIN_QUIET_PERIOD_SECONDS || $value > self::MAX_QUIET_PERIOD_SECONDS) {
            return self::DEFAULT_QUIET_PERIOD_SECONDS;
        }

        return $value;
    }
}
