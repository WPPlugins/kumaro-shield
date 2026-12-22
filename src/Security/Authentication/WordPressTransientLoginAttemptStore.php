<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

use Kumaro\Shield\Security\Event\Persistence\PersistenceException;

/**
 * WordPress-transient failed-login store (M3.1 state).
 *
 * Single-site semantics by construction: plain transients are
 * per-site, so tracking is site-scoped (no network-wide brute-force
 * policy in M3.1). One transient per network key holds failure
 * instants plus the emission marker — never one row per attempt.
 * Bounded three ways: fixed-length hashed keys, capped instant
 * lists, and TTLs exceeding the window.
 *
 * Key safety: `kumaro_shield_login_` + sha256 hex of the network
 * key — constant length regardless of hostile/long input, fixed
 * plugin prefix, no raw attacker data in option names.
 *
 * Concurrency note: read-modify-write is not atomic under
 * WordPress constraints; a race may undercount by the colliding
 * writes (observation degrades toward a slightly later threshold,
 * never toward false blocking — and M3.1 blocks nothing). Accepted
 * and documented; blocking milestones must revisit.
 *
 * Failure semantics: unreadable/corrupt state self-heals to empty
 * (ephemeral, reconstructible — unlike durable event rows, which
 * stay strict), always with a generic error_log line and never any
 * identity material. Write failures throw PersistenceException so
 * callers can skip derived verdicts while still recording certain
 * evidence. get_transient() absence/expiry (false) is routine, not
 * an error, and stays silent.
 */
final class WordPressTransientLoginAttemptStore implements LoginAttemptStore
{
    /**
     * Fixed plugin prefix for all tracker keys.
     */
    public const KEY_PREFIX = 'kumaro_shield_login_';

    /**
     * Maximum failure instants kept per network key (window counting
     * needs only recent history; the cap bounds attacker-driven growth).
     */
    public const MAX_TRACKED_FAILURES = 50;

    /**
     * TTL grace beyond the window, keeping active attackers' state
     * (and emission markers) alive across window edges.
     */
    public const TTL_BUFFER_SECONDS = 600;

    /**
     * @var int Evaluation window in seconds (drives TTL + pruning).
     */
    private $window_seconds;

    /**
     * @var callable Reads a transient: (string): mixed.
     */
    private $get_transient;

    /**
     * @var callable Writes a transient: (string, array, int): bool.
     */
    private $set_transient;

    /**
     * @param callable|null $get_transient (string $key): mixed.
     * @param callable|null $set_transient (string $key, array $value, int $ttl): bool.
     */
    public function __construct(
        int $window_seconds,
        ?callable $get_transient = null,
        ?callable $set_transient = null
    ) {
        $this->window_seconds = $window_seconds;

        $this->get_transient = $get_transient ?? static function (string $key) {
            return function_exists('get_transient') ? get_transient($key) : false;
        };

        $this->set_transient = $set_transient ?? static function (string $key, array $value, int $ttl): bool {
            if (!function_exists('set_transient')) {
                return false;
            }

            return set_transient($key, $value, $ttl) === true;
        };
    }

    /**
     * @throws PersistenceException
     */
    public function record_failure(string $network_key, \DateTimeImmutable $occurred_at): void
    {
        $state               = $this->read_state($network_key);
        $state['failures'][] = $occurred_at->getTimestamp();
        $state['failures']   = $this->prune_and_cap($state['failures'], $occurred_at->getTimestamp());

        $this->write_state($network_key, $state);
    }

    public function count_failures_since(string $network_key, \DateTimeImmutable $cutoff): int
    {
        $state  = $this->read_state($network_key);
        $cutoff = $cutoff->getTimestamp();
        $count  = 0;

        foreach ($state['failures'] as $timestamp) {
            if ($timestamp >= $cutoff) {
                $count++;
            }
        }

        return $count;
    }

    public function last_abuse_emitted_at(string $network_key): ?\DateTimeImmutable
    {
        $state = $this->read_state($network_key);

        if ($state['emitted'] === null) {
            return null;
        }

        return new \DateTimeImmutable('@' . $state['emitted']);
    }

    /**
     * @throws PersistenceException
     */
    public function mark_abuse_emitted(string $network_key, \DateTimeImmutable $at): void
    {
        $state             = $this->read_state($network_key);
        $state['emitted']  = $at->getTimestamp();

        $this->write_state($network_key, $state);
    }

    /**
     * Storage key for a network identity: fixed shape whatever the input.
     */
    public static function storage_key(string $network_key): string
    {
        return self::KEY_PREFIX . hash('sha256', $network_key);
    }

    /**
     * @return array{failures:array<int,int>,emitted:int|null}
     */
    private function read_state(string $network_key): array
    {
        $stored = call_user_func($this->get_transient, self::storage_key($network_key));

        if ($stored === false) {
            return ['failures' => [], 'emitted' => null];
        }

        if (!is_array($stored)) {
            error_log('Kumaro Shield: login attempt tracking state was unreadable; starting fresh.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); unreadable attempt state restarts fresh by design and must stay visible.
            return ['failures' => [], 'emitted' => null];
        }

        $failures = isset($stored['failures']) && is_array($stored['failures']) ? $stored['failures'] : [];
        $clean    = [];

        foreach ($failures as $timestamp) {
            if (is_int($timestamp)) {
                $clean[] = $timestamp;
            }
        }

        $emitted = isset($stored['emitted']) && is_int($stored['emitted']) ? $stored['emitted'] : null;

        if ($clean !== $failures || $emitted !== ($stored['emitted'] ?? null)) {
            error_log('Kumaro Shield: login attempt tracking state was unreadable; starting fresh.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); unreadable attempt state restarts fresh by design and must stay visible.
            return ['failures' => $clean, 'emitted' => $emitted];
        }

        return ['failures' => $clean, 'emitted' => $emitted];
    }

    /**
     * @param array<int,mixed> $failures
     * @return array<int,int>
     */
    private function prune_and_cap(array $failures, int $reference): array
    {
        $floor = $reference - $this->window_seconds;
        $kept  = [];

        foreach ($failures as $timestamp) {
            if (is_int($timestamp) && $timestamp >= $floor) {
                $kept[] = $timestamp;
            }
        }

        if (count($kept) > self::MAX_TRACKED_FAILURES) {
            $kept = array_slice($kept, -self::MAX_TRACKED_FAILURES);
        }

        return $kept;
    }

    /**
     * @param array{failures:array<int,int>,emitted:int|null} $state
     * @throws PersistenceException
     */
    private function write_state(string $network_key, array $state): void
    {
        $written = call_user_func(
            $this->set_transient,
            self::storage_key($network_key),
            $state,
            $this->window_seconds + self::TTL_BUFFER_SECONDS
        );

        if ($written !== true) {
            throw new PersistenceException('Login attempt tracking state could not be stored.');
        }
    }
}
