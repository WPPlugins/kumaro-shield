<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

/**
 * Bounded failed-login state contract (M3.1 tracking).
 *
 * Stores only what sliding-window abuse evaluation needs: failure
 * instants per network key plus the last abuse-emission marker.
 * Deliberately NOT a generic cache: four methods, failure instants
 * in, verdicts out. No usernames, no passwords, no enrichment.
 */
interface LoginAttemptStore
{
    /**
     * Record one failure occurrence (UTC instant).
     *
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On state-write failure.
     */
    public function record_failure(string $network_key, \DateTimeImmutable $occurred_at): void;

    /**
     * Failures at or after $cutoff (inclusive boundary).
     */
    public function count_failures_since(string $network_key, \DateTimeImmutable $cutoff): int;

    /**
     * Last abuse-event emission for the key, or null when never.
     */
    public function last_abuse_emitted_at(string $network_key): ?\DateTimeImmutable;

    /**
     * Remember an abuse-event emission (flood control).
     *
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On state-write failure.
     */
    public function mark_abuse_emitted(string $network_key, \DateTimeImmutable $at): void;
}
