<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseRuntime;

use Kumaro\Shield\Security\Abuse\AbuseStateSnapshot;
use Kumaro\Shield\Security\Abuse\AbuseStateStore;
use Kumaro\Shield\Security\Abuse\ActorKey;

/**
 * Operation-counting AbuseStateStore decorator (M7.8).
 *
 * Wraps any store and counts reads versus writes so quiet-request
 * and active-request budgets are observable facts, not estimates:
 * - reads: snapshot(), count()
 * - writes: increment(), compare_and_swap(), prune_expired()
 *
 * Pure accounting: no behavior change, no failure change, no
 * enforcement. Plain increments: a single request performs
 * dozens of store operations at most, so integer overflow is
 * physically unreachable and no saturation games are needed.
 */
final class CountingAbuseStateStore implements AbuseStateStore
{
    /**
     * @var AbuseStateStore
     */
    private $inner;

    /**
     * @var int
     */
    private $reads = 0;

    /**
     * @var int
     */
    private $writes = 0;

    public function __construct(AbuseStateStore $inner)
    {
        $this->inner = $inner;
    }

    public function inner(): AbuseStateStore
    {
        return $this->inner;
    }

    public function reads(): int
    {
        return $this->reads;
    }

    public function writes(): int
    {
        return $this->writes;
    }

    public function total(): int
    {
        return $this->reads + $this->writes;
    }

    public function increment(
        ActorKey $actor,
        string $window,
        int $bucket_id,
        string $counter,
        int $amount,
        int $now,
        int $ttl_seconds
    ): void {
        $this->bump_writes();

        $this->inner->increment($actor, $window, $bucket_id, $counter, $amount, $now, $ttl_seconds);
    }

    public function snapshot(ActorKey $actor, string $window, int $bucket_id, int $now): ?AbuseStateSnapshot
    {
        $this->bump_reads();

        return $this->inner->snapshot($actor, $window, $bucket_id, $now);
    }

    public function compare_and_swap(AbuseStateSnapshot $expected, AbuseStateSnapshot $updated): bool
    {
        $this->bump_writes();

        return $this->inner->compare_and_swap($expected, $updated);
    }

    public function prune_expired(int $now, int $limit = 100): int
    {
        $this->bump_writes();

        return $this->inner->prune_expired($now, $limit);
    }

    public function count(int $now): int
    {
        $this->bump_reads();

        return $this->inner->count($now);
    }

    private function bump_reads(): void
    {
        $this->reads++;
    }

    private function bump_writes(): void
    {
        $this->writes++;
    }
}
