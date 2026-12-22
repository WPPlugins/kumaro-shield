<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

/**
 * Temporary source-lockout enforcement policy (M3.2 verdicts, M3.3 configurable).
 *
 * Conservative by construction:
 * - network sources only — never accounts (locking a username would
 *   let attackers lock victims out at will);
 * - the generic `unknown` identity is never blocked (it would lock
 *   every unidentifiable visitor together);
 * - nothing is permanent: every denial carries a UTC expiry and all
 *   enforcement expires automatically;
 * - bounded escalation (defaults 5 min → 15 min → 60 min hard maximum)
 *   on recent repeat cycles only, decaying after a quiet period
 *   (default one day). M3.3 allows bounded configured durations and
 *   quiet periods; out-of-range or non-monotonic values fall back to
 *   the approved defaults so protection can never become permanent.
 *
 * Failure posture: unreadable state fails OPEN (ALLOW + generic
 * log) — a lockout must always rest on evidence, never on doubt.
 * A freshly established crossing still denies the current request
 * even if its durable record cannot be written (in-memory decision
 * stands; future requests fail open per the read path).
 */
final class AuthenticationEnforcementPolicy
{
    /**
     * Lockout durations in seconds per escalation tier (5 min, 15 min,
     * 60 min hard maximum). Short first: M3.2 observes before it bites.
     * M3.3 defaults — configurable within 60-86400s, non-decreasing.
     *
     * @var array<int,int>
     */
    public const LOCKOUT_DURATIONS = [300, 900, 3600];

    /**
     * Highest escalation tier (index into LOCKOUT_DURATIONS).
     */
    public const MAX_LEVEL = 2;

    /**
     * Repeat crossings within this window escalate; older history
     * decays back to tier 0 (separate campaigns, not persistence).
     * Exact rule: elapsed seconds since the last lockout creation
     * strictly below this value escalate; elapsed at or above it
     * decay. Storage retention always covers this window plus a
     * buffer (see the transient store), so the rule is reachable.
     * M3.3 default — configurable within 3600-2592000s.
     */
    public const QUIET_PERIOD_SECONDS = 86400;

    /**
     * @var LockoutStore
     */
    private $store;

    /**
     * @var array<int,int> Effective [tier0, tier1, tier2] durations.
     */
    private $lockout_durations;

    /**
     * @var int Effective quiet period in seconds.
     */
    private $quiet_period_seconds;

    /**
     * @param array<int,int>|null $lockout_durations Custom tiers; invalid
     *     values (wrong count, non-integers, out of 60-86400s range, or
     *     decreasing) fall back to LOCKOUT_DURATIONS.
     * @param int|null $quiet_period_seconds Custom quiet period; values
     *     outside 3600-2592000s fall back to QUIET_PERIOD_SECONDS.
     */
    public function __construct(LockoutStore $store, ?array $lockout_durations = null, ?int $quiet_period_seconds = null)
    {
        $this->store                = $store;
        $this->lockout_durations    = self::coerce_durations($lockout_durations);
        $this->quiet_period_seconds = self::coerce_quiet($quiet_period_seconds);
    }

    /**
     * Effective tier durations ([tier0, tier1, tier2]).
     *
     * @return array<int,int>
     */
    public function lockout_durations(): array
    {
        return $this->lockout_durations;
    }

    public function quiet_period_seconds(): int
    {
        return $this->quiet_period_seconds;
    }

    /**
     * Is this source denied right now? Read-only: evaluation never
     * creates, extends, or mutates lockout state.
     */
    public function evaluate(string $network_key, \DateTimeImmutable $now): AuthenticationDecision
    {
        if ($network_key === ClientAddress::UNKNOWN) {
            return AuthenticationDecision::allow('unknown_source');
        }

        try {
            $state = $this->store->read_lockout($network_key);
        } catch (\Throwable $e) {
            error_log( // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string plus exception class token only; no message, trace, or PII); lockout-state trouble fails open visibly by design.
                sprintf(
                    'Kumaro Shield: lockout state unreadable (%s); authentication continuing unlocked.',
                    get_class($e)
                )
            );

            return AuthenticationDecision::allow('state_unavailable');
        }

        if ($state === null) {
            return AuthenticationDecision::allow('no_lockout');
        }

        if ($state->locked_until() <= $now->getTimestamp()) {
            return AuthenticationDecision::allow('lockout_expired');
        }

        return AuthenticationDecision::temporarily_deny(
            new \DateTimeImmutable('@' . $state->locked_until()),
            $now,
            'source_locked'
        );
    }

    /**
     * Record a fresh threshold crossing as a lockout and deny the
     * current request. Call only for genuinely new abuse cycles —
     * never per denied request (lockout duration stays deterministic
     * no matter how loudly automation hammers during the lock).
     *
     * Unknown sources are observed, never blocked.
     */
    public function enforce_lockout(string $network_key, \DateTimeImmutable $now): AuthenticationDecision
    {
        if ($network_key === ClientAddress::UNKNOWN) {
            return AuthenticationDecision::allow('unknown_source');
        }

        $now_timestamp = $now->getTimestamp();
        $level         = 0;

        try {
            $previous = $this->store->read_lockout($network_key);

            // Quiet-period rule (exact): elapsed seconds since the last
            // lockout creation strictly below the effective quiet period
            // escalate; elapsed at or above it decays to base. The
            // endpoint belongs to the new cycle — mirroring lockout
            // expiry, where now >= locked_until already allows.
            if ($previous !== null && $previous->last_lockout_at() > $now_timestamp - $this->quiet_period_seconds) {
                // Recent repeat cycle: escalate one tier, capped at the
                // maximum (stays there — never resets to base, never beyond).
                $level = $previous->level() >= self::MAX_LEVEL
                    ? self::MAX_LEVEL
                    : $previous->level() + 1;
            }
        } catch (\Throwable $e) {
            // Level unknown: shortest lockout, logged below with the write.
            error_log( // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string plus exception class token only; no message, trace, or PII); lockout-state trouble fails open visibly by design.
                sprintf(
                    'Kumaro Shield: lockout history unreadable (%s); applying base lockout.',
                    get_class($e)
                )
            );
        }

        $locked_until = $now_timestamp + $this->lockout_durations[$level];

        try {
            $this->store->write_lockout($network_key, new LockoutState($locked_until, $level, $now_timestamp));
        } catch (\Throwable $e) {
            // Durability lost, decision stands: this request was
            // abusive on established evidence; future requests fail
            // open through the read path until storage recovers.
            error_log( // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string plus exception class token only; no message, trace, or PII); lockout-state trouble fails open visibly by design.
                sprintf(
                    'Kumaro Shield: lockout state unwritable (%s); current request still denied.',
                    get_class($e)
                )
            );
        }

        return AuthenticationDecision::temporarily_deny(
            new \DateTimeImmutable('@' . $locked_until),
            $now,
            'source_locked'
        );
    }

    /**
     * @param array<int,mixed>|null $durations
     * @return array<int,int>
     */
    private static function coerce_durations(?array $durations): array
    {
        if ($durations === null) {
            return self::LOCKOUT_DURATIONS;
        }

        $values = array_values($durations);

        if (count($values) !== 3) {
            return self::LOCKOUT_DURATIONS;
        }

        $clean = [];

        foreach ($values as $duration) {
            if (!is_int($duration)) {
                return self::LOCKOUT_DURATIONS;
            }

            if ($duration < AuthenticationProtectionConfiguration::MIN_LOCKOUT_SECONDS
                || $duration > AuthenticationProtectionConfiguration::MAX_LOCKOUT_SECONDS) {
                return self::LOCKOUT_DURATIONS;
            }

            $clean[] = $duration;
        }

        if ($clean[0] > $clean[1] || $clean[1] > $clean[2]) {
            return self::LOCKOUT_DURATIONS;
        }

        return $clean;
    }

    private static function coerce_quiet(?int $quiet): int
    {
        if (!is_int($quiet)) {
            return self::QUIET_PERIOD_SECONDS;
        }

        if ($quiet < AuthenticationProtectionConfiguration::MIN_QUIET_PERIOD_SECONDS
            || $quiet > AuthenticationProtectionConfiguration::MAX_QUIET_PERIOD_SECONDS) {
            return self::QUIET_PERIOD_SECONDS;
        }

        return $quiet;
    }
}
