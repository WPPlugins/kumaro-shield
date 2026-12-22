<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

use Kumaro\Shield\Security\Event\Persistence\PersistenceException;

/**
 * WordPress-transient lockout store (M3.2 state).
 *
 * Site-scoped plain transients (no network-wide lockout in M3.2):
 * one record per network identity, fixed hashed keys
 * (`kumaro_shield_lockout_` + sha256 — constant length for hostile
 * input, no raw addresses in option names), fixed TTL covering the
 * escalation quiet period plus buffer (M3.2A: deliberately NOT the
 * active lockout duration, so history survives expiry). Missing or
 * expired transients simply read as absent; active blocking is
 * decided solely by timestamp comparison against `locked_until`
 * (expiry IS the unlock); no delete API is needed and none exists.
 *
 * Corrupt state self-heals to absent with a generic log line
 * (ephemeral, reconstructible — unlike durable event rows, which
 * stay strict). Write failures throw so callers degrade loudly.
 */
final class WordPressTransientLockoutStore implements LockoutStore
{
    /**
     * Fixed plugin prefix for all lockout keys.
     */
    public const KEY_PREFIX = 'kumaro_shield_lockout_';

    /**
     * Retention buffer beyond the escalation quiet period. The stored
     * lifetime is the policy quiet period plus this buffer — deliberately
     * NOT tied to the active lockout duration, so escalation history
     * survives the full evaluation window after a lockout expires.
     * Expiry only bounds storage; enforcement always compares
     * timestamps, so retained history can never continue blocking.
     */
    public const TTL_BUFFER_SECONDS = 3600;

    /**
     * @var callable Reads a transient: (string): mixed.
     */
    private $get_transient;

    /**
     * @var callable Writes a transient: (string, array, int): bool.
     */
    private $set_transient;

    /**
     * @var int Effective escalation quiet period driving retention TTL.
     */
    private $quiet_period_seconds;

    /**
     * @param callable|null $get_transient (string $key): mixed.
     * @param callable|null $set_transient (string $key, array $value, int $ttl): bool.
     * @param int|null $quiet_period_seconds Custom quiet period for TTL;
     *     out-of-range values fall back to the policy default so storage
     *     always covers the evaluation window plus buffer.
     */
    public function __construct(?callable $get_transient = null, ?callable $set_transient = null, ?int $quiet_period_seconds = null)
    {
        $this->get_transient = $get_transient ?? static function (string $key) {
            return function_exists('get_transient') ? get_transient($key) : false;
        };

        $this->set_transient = $set_transient ?? static function (string $key, array $value, int $ttl): bool {
            if (!function_exists('set_transient')) {
                return false;
            }

            return set_transient($key, $value, $ttl) === true;
        };

        if (is_int($quiet_period_seconds)
            && $quiet_period_seconds >= AuthenticationProtectionConfiguration::MIN_QUIET_PERIOD_SECONDS
            && $quiet_period_seconds <= AuthenticationProtectionConfiguration::MAX_QUIET_PERIOD_SECONDS) {
            $this->quiet_period_seconds = $quiet_period_seconds;
        } else {
            $this->quiet_period_seconds = AuthenticationEnforcementPolicy::QUIET_PERIOD_SECONDS;
        }
    }

    public function quiet_period_seconds(): int
    {
        return $this->quiet_period_seconds;
    }

    public function read_lockout(string $network_key): ?LockoutState
    {
        $stored = call_user_func($this->get_transient, self::storage_key($network_key));

        if ($stored === false) {
            return null;
        }

        if (!is_array($stored)) {
            error_log('Kumaro Shield: lockout state was unreadable; treating source as unlocked.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); unreadable lockout state fails open to unlocked by design and must stay visible.
            return null;
        }

        $locked_until    = isset($stored['locked_until']) ? $stored['locked_until'] : null;
        $level           = isset($stored['level']) ? $stored['level'] : null;
        $last_lockout_at = isset($stored['last_lockout_at']) ? $stored['last_lockout_at'] : null;

        if (!is_int($locked_until) || !is_int($level) || !is_int($last_lockout_at)) {
            error_log('Kumaro Shield: lockout state was unreadable; treating source as unlocked.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); unreadable lockout state fails open to unlocked by design and must stay visible.
            return null;
        }

        try {
            return new LockoutState($locked_until, $level, $last_lockout_at);
        } catch (\InvalidArgumentException $e) {
            error_log('Kumaro Shield: lockout state was unreadable; treating source as unlocked.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); unreadable lockout state fails open to unlocked by design and must stay visible.
            return null;
        }
    }

    /**
     * @throws PersistenceException
     */
    public function write_lockout(string $network_key, LockoutState $state): void
    {
        $written = call_user_func(
            $this->set_transient,
            self::storage_key($network_key),
            [
                'locked_until'    => $state->locked_until(),
                'level'           => $state->level(),
                'last_lockout_at' => $state->last_lockout_at(),
            ],
            $this->quiet_period_seconds + self::TTL_BUFFER_SECONDS
        );

        if ($written !== true) {
            throw new PersistenceException('Lockout state could not be stored.');
        }
    }

    /**
     * Storage key for a network identity: fixed shape whatever the input.
     */
    public static function storage_key(string $network_key): string
    {
        return self::KEY_PREFIX . hash('sha256', $network_key);
    }
}
