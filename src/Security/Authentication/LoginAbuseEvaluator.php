<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

/**
 * Deterministic sliding-window abuse evaluator (M3.1 verdicts).
 *
 * Initial policy (documented as a starting point, not universal
 * truth): 5 failures from one normalized network identity within
 * 900 seconds (15 minutes) — beyond plausible human typo bursts,
 * sensitive enough for slow sprays. Counts use an inclusive cutoff
 * (occurred_at >= now - window); exactly-once emission per active
 * window via the store's emission marker (attempts 6, 7, 8 stay
 * silent until the window slides and a fresh crossing occurs).
 *
 * Pure verdict logic over the injected store: no WordPress, no I/O
 * of its own, fully deterministic for a given store state and time.
 */
final class LoginAbuseEvaluator
{
    /**
     * Evaluation window in seconds (15 minutes).
     */
    public const WINDOW_SECONDS = 900;

    /**
     * Failures within the window that constitute abuse.
     */
    public const FAILURE_THRESHOLD = 5;

    /**
     * @var LoginAttemptStore
     */
    private $store;

    /**
     * @var int
     */
    private $window_seconds;

    /**
     * @var int
     */
    private $threshold;

    /**
     * @throws \InvalidArgumentException On meaningless policy values.
     */
    public function __construct(
        LoginAttemptStore $store,
        int $window_seconds = self::WINDOW_SECONDS,
        int $threshold = self::FAILURE_THRESHOLD
    ) {
        if ($window_seconds < 60) {
            throw new \InvalidArgumentException('Abuse evaluation window must be at least 60 seconds.');
        }

        if ($threshold < 2) {
            throw new \InvalidArgumentException('Abuse failure threshold must be at least 2.');
        }

        $this->store          = $store;
        $this->window_seconds = $window_seconds;
        $this->threshold      = $threshold;
    }

    public function window_seconds(): int
    {
        return $this->window_seconds;
    }

    public function threshold(): int
    {
        return $this->threshold;
    }

    /**
     * Record one failure occurrence for later evaluation.
     */
    public function record_failure(string $network_key, \DateTimeImmutable $occurred_at): void
    {
        $this->store->record_failure($network_key, $occurred_at);
    }

    /**
     * Failures from the key inside the current window.
     */
    public function failure_count_since(string $network_key, \DateTimeImmutable $now): int
    {
        return $this->store->count_failures_since($network_key, $this->cutoff($now));
    }

    /**
     * Whether a threshold event should be emitted now: count reached
     * AND no emission already recorded inside the current window.
     */
    public function should_emit_abuse_event(string $network_key, \DateTimeImmutable $now): bool
    {
        if ($this->failure_count_since($network_key, $now) < $this->threshold) {
            return false;
        }

        $last = $this->store->last_abuse_emitted_at($network_key);

        return $last === null || $last < $this->cutoff($now);
    }

    /**
     * Remember an abuse-event emission (call only after it dispatched).
     */
    public function mark_abuse_emitted(string $network_key, \DateTimeImmutable $at): void
    {
        $this->store->mark_abuse_emitted($network_key, $at);
    }

    /**
     * Inclusive window start: failures at exactly this instant count.
     */
    public function cutoff(\DateTimeImmutable $now): \DateTimeImmutable
    {
        return $now->sub(new \DateInterval('PT' . $this->window_seconds . 'S'))
            ->setTimezone(new \DateTimeZone('UTC'));
    }
}
