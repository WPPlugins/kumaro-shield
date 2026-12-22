<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Journal;

/**
 * Deterministic journal pruner (M4.4 foundation).
 *
 * Explicit invocation only: no cron, no request-time
 * auto-pruning here (scheduling reuses the existing daily
 * maintenance hook). Delegates to the repository's bounded
 * completed-only deletion and returns the removed row count,
 * so callers observe exactly what happened. Incomplete
 * records are preserved by construction — the repository
 * never deletes them, so this pruner cannot either.
 */
final class HardeningJournalPruner
{
    /**
     * @var HardeningChangeJournalRepository
     */
    private $repository;

    /**
     * @var HardeningJournalRetentionPolicy
     */
    private $policy;

    public function __construct(
        HardeningChangeJournalRepository $repository,
        HardeningJournalRetentionPolicy $policy
    ) {
        $this->repository = $repository;
        $this->policy     = $policy;
    }

    /**
     * Remove completed records older than the policy cutoff for
     * $now (current UTC time when omitted — inject $now in
     * tests).
     *
     * @return int Deleted rows.
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On storage failure.
     */
    public function prune(?\DateTimeImmutable $now = null): int
    {
        if ($now === null) {
            $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        }

        return $this->repository->delete_completed_older_than($this->policy->cutoff($now));
    }
}
