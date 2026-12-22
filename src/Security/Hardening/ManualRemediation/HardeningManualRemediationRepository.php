<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\ManualRemediation;

/**
 * Domain-facing manual-remediation repository contract (M4.7 tracking).
 *
 * Read-only on purpose: read cases back by case or
 * resolution identity and list bounded newest-first views
 * for administration (including open actionable cases). No
 * creation, no transitions, no generic CRUD, no delete —
 * case writes are a Pro workflow capability owned by the
 * separately distributed add-on (T2 separation). One
 * manual_remediation_required resolution maps to zero or
 * one case, enforced by a unique resolution constraint
 * underneath; rows stay versioned for Pro's atomic
 * compare-and-swap transitions.
 */
interface HardeningManualRemediationRepository
{
    /**
     * Retrieve by opaque case identity, or null when absent.
     *
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On storage failure or corrupt rows.
     */
    public function find_by_id(string $case_id): ?HardeningManualRemediationCase;

    /**
     * The single case for a resolution, or null when the
     * governance decision has no tracking case yet.
     *
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On storage failure or corrupt rows.
     */
    public function find_for_resolution(string $resolution_id): ?HardeningManualRemediationCase;

    /**
     * Newest-first bounded listing (updated_at DESC,
     * internal id DESC tiebreak — fully deterministic).
     *
     * @return HardeningManualRemediationCase[]
     * @throws \InvalidArgumentException When $limit is outside 1..MAX_RECENT_LIMIT.
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On storage failure or corrupt rows.
     */
    public function recent(int $limit): array;

    /**
     * Newest-first bounded listing of actionable cases
     * (open and in_progress only). Same bounds and ordering
     * as recent(). Terminal cases never appear here.
     *
     * @return HardeningManualRemediationCase[]
     * @throws \InvalidArgumentException When $limit is outside 1..MAX_RECENT_LIMIT.
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On storage failure or corrupt rows.
     */
    public function open_cases(int $limit): array;
}
