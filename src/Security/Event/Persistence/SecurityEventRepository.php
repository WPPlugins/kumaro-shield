<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Event\Persistence;

use Kumaro\Shield\Security\Event\SecurityEvent;

/**
 * Domain-facing security-event repository contract (M2.2 foundation).
 *
 * Narrow on purpose: persist, retrieve by identity, bounded recent
 * listing, and cutoff deletion for retention. No arbitrary querying,
 * no raw SQL fragments, no driver exposure. Implementations must
 * document ordering, absence, duplicate and failure semantics.
 */
interface SecurityEventRepository
{
    /**
     * Persist one event. Sanitization happens inside save, so every
     * write path is covered regardless of caller.
     *
     * @throws PersistenceException On storage failure, duplicate event
     *     identity, or storage-policy violation.
     */
    public function save(SecurityEvent $event): void;

    /**
     * Retrieve by opaque event ID, or null when absent.
     *
     * @throws PersistenceException On storage failure or corrupt rows.
     */
    public function find_by_id(string $event_id): ?SecurityEvent;

    /**
     * Newest-first bounded listing (occurred_at DESC, internal id DESC
     * tiebreak — fully deterministic).
     *
     * @return SecurityEvent[]
     * @throws \InvalidArgumentException When $limit is outside 1..MAX_RECENT_LIMIT.
     * @throws PersistenceException On storage failure or corrupt rows.
     */
    public function recent(int $limit): array;

    /**
     * Newest-first bounded listing restricted to the given event
     * types (M3.4 operational view: filtering happens in the
     * database, never by scanning thousands of unrelated events in
     * PHP). Same deterministic ordering as recent(). No schema
     * change, no query language — one fixed filtered statement.
     *
     * @param array<int,string> $types Non-empty list of event-type values.
     * @return SecurityEvent[]
     * @throws \InvalidArgumentException When $types is empty/invalid or
     *     $limit is outside 1..MAX_RECENT_LIMIT.
     * @throws PersistenceException On storage failure or corrupt rows.
     */
    public function recent_by_types(array $types, int $limit): array;

    /**
     * Delete events with occurred_at strictly before $cutoff
     * (boundary instant itself is preserved). Batched internally.
     *
     * @return int Number of deleted rows.
     * @throws PersistenceException On storage failure.
     */
    public function delete_older_than(\DateTimeImmutable $cutoff): int;
}
