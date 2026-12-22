<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Review;

/**
 * Domain-facing resolution repository contract (M4.6 governance).
 *
 * Read-only on purpose: retrieve the single resolution for
 * a journal entry and list recent resolutions newest-first.
 * No persistence here — recording is a Pro workflow
 * capability owned by the separately distributed add-on
 * (T2 separation). One journal entry maps to zero or one
 * final resolution, enforced by a unique journal constraint
 * underneath.
 */
interface HardeningRecoveryResolutionRepository
{
    /**
     * The single resolution for a journal entry, or null when
     * the attempt is still unresolved.
     *
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On storage failure or corrupt rows.
     */
    public function find_for_journal(string $journal_id): ?HardeningRecoveryResolution;

    /**
     * Newest-first bounded listing (reviewed_at DESC, internal
     * id DESC tiebreak — fully deterministic).
     *
     * @return HardeningRecoveryResolution[]
     * @throws \InvalidArgumentException When $limit is outside 1..MAX_RECENT_LIMIT.
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On storage failure or corrupt rows.
     */
    public function recent(int $limit): array;
}
