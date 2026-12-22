<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

use Kumaro\Shield\Security\Event\Persistence\PersistenceException;

/**
 * Finding repository port (M5.9 foundation).
 *
 * The only durable-finding capability the rest of the plugin
 * may use. Recording is an upsert keyed by fingerprint with
 * run-level deduplication: the same fingerprint observed again
 * in the SAME scan run is a replay (no occurrence change); in
 * a DIFFERENT run it is a recurrence (occurrence +1, last-seen
 * advances). Acknowledgement is the only admin mutation;
 * resolution-by-absence is a system transition guarded by
 * completed coverage (PARTIAL_SCAN_NEVER_RESOLVES_FINDINGS).
 *
 * Implementations must keep these semantics identical: the
 * WordPress SQL repository and the in-memory repository are
 * interchangeable behind this port.
 */
interface FindingRepository
{
    /**
     * Record one normalized candidate observed in the given scan
     * run at the given time. Creates an OPEN finding on first
     * sight; on recurrence updates last-seen, run linkage and
     * occurrence count per the run-dedup rule; reopens RESOLVED
     * findings to OPEN when the evidence reappears.
     *
     * @throws PersistenceException When the write fails.
     * @throws \InvalidArgumentException On bad run IDs/timestamps.
     */
    public function record(FindingCandidate $candidate, string $run_id, int $now): Finding;

    /**
     * @throws PersistenceException On read failure.
     */
    public function find_by_id(int $id): ?Finding;

    /**
     * @throws PersistenceException On read failure.
     */
    public function find_by_fingerprint(string $fingerprint): ?Finding;

    /**
     * Bounded filtered listing (filters/sort/pagination validated
     * by FindingQuery before any storage is touched).
     *
     * @throws PersistenceException On read failure.
     */
    public function list(FindingQuery $query): FindingPage;

    /**
     * Acknowledge an OPEN finding: administrator has reviewed
     * this finding (NOT safe, NOT false positive, NOT resolved).
     * Re-acknowledging an ACKNOWLEDGED finding is idempotent
     * (no state change). Any other status rejects with
     * FindingTransitionException.
     *
     * @throws FindingTransitionException On illegal transitions.
     * @throws PersistenceException When the write fails.
     * @throws \InvalidArgumentException On bad actors/reasons/times.
     */
    public function acknowledge(int $id, int $user_id, string $reason, int $now): Finding;

    /**
     * Resolve OPEN and ACKNOWLEDGED findings of one source type
     * that were NOT seen in the just-completed run: at the end
     * of a successful completed scan scope, evidence previously
     * seen but now absent is eligible for RESOLVED
     * (resolution `rescan_absent`). Returns the resolved count.
     *
     * Hard rules enforced before any row is touched:
     * incomplete coverage rejects (PARTIAL_SCAN_NEVER_RESOLVES),
     * and only the coverage's source type resolves (source
     * isolation: a signature scan can never resolve a heuristic
     * finding).
     *
     * @throws PersistenceException When the write fails.
     * @throws \InvalidArgumentException On incomplete coverage.
     */
    public function resolve_absent(string $source_type, string $completed_run_id, FindingCoverage $coverage, int $now): int;
}
