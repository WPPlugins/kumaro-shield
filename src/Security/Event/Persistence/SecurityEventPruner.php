<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Event\Persistence;

/**
 * Deterministic retention pruner (M2.2 foundation).
 *
 * Explicit invocation only: no cron, no request-time auto-pruning,
 * no background scheduling (those arrive once pruning behavior is
 * proven). Delegates deletion to the repository's batched
 * delete-before boundary and returns the removed row count, so
 * callers (and future schedulers) observe exactly what happened.
 */
final class SecurityEventPruner
{
    /**
     * @var SecurityEventRepository
     */
    private $repository;

    /**
     * @var SecurityEventRetentionPolicy
     */
    private $policy;

    public function __construct(
        SecurityEventRepository $repository,
        SecurityEventRetentionPolicy $policy
    ) {
        $this->repository = $repository;
        $this->policy     = $policy;
    }

    /**
     * Remove events older than the policy cutoff for $now
     * (current UTC time when omitted — inject $now in tests).
     *
     * @return int Deleted rows.
     * @throws PersistenceException On storage failure.
     */
    public function prune(?\DateTimeImmutable $now = null): int
    {
        if ($now === null) {
            $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        }

        return $this->repository->delete_older_than($this->policy->cutoff($now));
    }
}
