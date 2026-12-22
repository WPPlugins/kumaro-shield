<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Journal;

/**
 * Domain-facing change-journal repository contract (M4.4 foundation).
 *
 * Narrow on purpose: persist a STARTED attempt, finalize it
 * exactly once per outcome, retrieve by identity, bounded
 * newest-first listings, bounded incomplete listing for
 * recovery analysis, and cutoff deletion of completed records
 * for retention. No arbitrary updates, no raw SQL fragments,
 * no driver exposure, no unbounded listing. Implementations
 * must document ordering, absence, duplicate, conflict, and
 * corruption semantics.
 */
interface HardeningChangeJournalRepository
{
    /**
     * Persist one STARTED attempt. The entry must be started;
     * completed entries are never born directly.
     *
     * @throws \InvalidArgumentException When the entry is not started.
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On duplicate identity or storage failure.
     */
    public function start(HardeningChangeJournalEntry $entry): void;

    /**
     * Finalize a STARTED attempt. The completed entry must carry
     * the same identity, control, desired state, and
     * before-state as the stored STARTED record — history is
     * never rewritten. An identical re-finalization succeeds
     * idempotently (crash-retry safe); a conflicting one fails
     * loudly.
     *
     * @throws \InvalidArgumentException When the completed entry is malformed or mismatched.
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On unknown identity, conflict, corruption, or storage failure.
     */
    public function complete(string $journal_id, HardeningChangeJournalEntry $completed): void;

    /**
     * Retrieve by opaque journal ID, or null when absent.
     *
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On storage failure or corrupt rows.
     */
    public function find_by_id(string $journal_id): ?HardeningChangeJournalEntry;

    /**
     * Newest-first bounded listing (started_at DESC, internal id
     * DESC tiebreak — fully deterministic).
     *
     * @return HardeningChangeJournalEntry[]
     * @throws \InvalidArgumentException When $limit is outside 1..MAX_RECENT_LIMIT.
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On storage failure or corrupt rows.
     */
    public function recent(int $limit): array;

    /**
     * Newest-first bounded listing of STARTED (incomplete)
     * attempts for recovery analysis. Same bounds and ordering
     * as recent(). Reading an incomplete record never
     * authorizes rollback — it is evidence only.
     *
     * @return HardeningChangeJournalEntry[]
     * @throws \InvalidArgumentException When $limit is outside 1..MAX_RECENT_LIMIT.
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On storage failure or corrupt rows.
     */
    public function find_incomplete(int $limit): array;

    /**
     * Delete completed records finished strictly before $cutoff
     * (the boundary instant itself is preserved). Incomplete
     * records are never eligible, regardless of age. Batched
     * internally.
     *
     * @return int Number of deleted rows.
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On storage failure.
     */
    public function delete_completed_older_than(\DateTimeImmutable $cutoff): int;
}
