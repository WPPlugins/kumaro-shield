<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

use Kumaro\Shield\Security\Event\Persistence\PersistenceException;

/**
 * Finding ingestion port (M5.9 foundation).
 *
 * Consumes scanner observations when explicitly invoked by
 * future orchestration — never automatically, never on boot,
 * never on cron. Each registered adapter owns exactly one
 * source type (no giant switch, no cross-source merging);
 * observations no adapter claims (including MATCHED integrity
 * outcomes) produce no finding and return null.
 *
 * Crash-replay safety: recording is idempotent per
 * (fingerprint, run) — replaying the same batch/file within
 * the same run never inflates occurrence counts.
 */
final class FindingRecorder
{
    /**
     * @var FindingRepository
     */
    private $repository;

    /**
     * @var FindingObservationAdapter[]
     */
    private $adapters;

    /**
     * @param array<array-key,mixed> $adapters
     * @throws \InvalidArgumentException When no adapters are registered.
     */
    public function __construct(FindingRepository $repository, array $adapters)
    {
        $clean = [];

        foreach (array_values($adapters) as $adapter) {
            if (!$adapter instanceof FindingObservationAdapter) {
                throw new \InvalidArgumentException('Finding recorder carries observation adapters.');
            }

            $clean[] = $adapter;
        }

        if ($clean === []) {
            throw new \InvalidArgumentException('Finding recorder requires at least one adapter.');
        }

        $this->repository = $repository;
        $this->adapters   = $clean;
    }

    /**
     * Normalize one observation and record it for the given scan
     * run. Returns the durable finding, or null when the
     * observation carries no reviewable evidence.
     *
     * @param mixed $observation One scanner observation object.
     * @throws PersistenceException When the write fails.
     * @throws \InvalidArgumentException On bad run IDs/timestamps.
     */
    public function record($observation, FindingEvidenceContext $context, string $run_id, int $now): ?Finding
    {
        foreach ($this->adapters as $adapter) {
            $candidate = $adapter->adapt($observation, $context);

            if ($candidate !== null) {
                return $this->repository->record($candidate, $run_id, $now);
            }
        }

        return null;
    }
}
