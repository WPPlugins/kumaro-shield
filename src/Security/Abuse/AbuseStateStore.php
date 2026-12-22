<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Narrow future behavioral state-store contract (M7.2).
 *
 * Only the operations justified by M7.3 (bounded store) and
 * M7.4 (frequency aggregation) — deliberately not a generic
 * repository framework. No DB implementation exists in M7.2;
 * M7.3 must honor every guarantee documented here.
 *
 * Concurrency contract for implementers:
 * - increment() is atomic: concurrent increments to the same
 *   (actor, window, bucket, counter) never silently lose an
 *   update. Single-statement UPSERT-style mutation, never
 *   read-modify-write.
 * - Counters saturate (AbuseCounter::MAX_VALUE); saturation is
 *   exact under concurrency, never a wrap.
 * - Updates are expiry-safe: a live record is never given an
 *   earlier expiry by a concurrent write, and expired records
 *   are never resurrected — increments at/after expiry start
 *   a fresh record.
 * - compare_and_swap() is version-aware: it succeeds only
 *   when the stored revision matches the expected snapshot's
 *   revision, then stores the update at revision + 1.
 * - prune_expired() is bounded by $limit so expiry never
 *   requires a full-table scan on the request path.
 *
 * Failure contract for callers: any store exception means
 * degraded intelligence, never a security verdict. Callers
 * must catch and continue the request (fail open). No
 * exception from state infrastructure may imply blocking,
 * and this interface exposes no read path capable of
 * expressing authority.
 *
 * Hot-path contract: quiet requests must need no write, no
 * event, no full history read, no scan, and no network call.
 * Administrative enumeration, if ever needed, requires a
 * separate bounded/paginated read model — not this
 * interface, which offers no list operation by design.
 */
interface AbuseStateStore
{
    /**
     * Atomically add $amount to one saturating counter,
     * creating the (actor, window, bucket) record with
     * absolute expiry now + $ttl_seconds when absent.
     *
     * @throws \InvalidArgumentException On out-of-contract input.
     * @throws \RuntimeException On infrastructure failure (caller
     *     must treat as degraded intelligence and continue).
     */
    public function increment(
        ActorKey $actor,
        string $window,
        int $bucket_id,
        string $counter,
        int $amount,
        int $now,
        int $ttl_seconds
    ): void;

    /**
     * Read one record, or null when absent or expired. Expired
     * records read as absent even before pruning runs.
     *
     * @throws \InvalidArgumentException On out-of-contract input.
     * @throws \RuntimeException On infrastructure failure (fail open).
     */
    public function snapshot(ActorKey $actor, string $window, int $bucket_id, int $now): ?AbuseStateSnapshot;

    /**
     * Store $updated only when the stored revision equals
     * $expected->revision(); false otherwise (no write).
     * Enforces same actor/window/bucket lineage on both sides.
     *
     * @throws \InvalidArgumentException On out-of-contract input.
     * @throws \RuntimeException On infrastructure failure (fail open).
     */
    public function compare_and_swap(AbuseStateSnapshot $expected, AbuseStateSnapshot $updated): bool;

    /**
     * Delete up to $limit records with expiry <= $now.
     *
     * @return int Number of records removed (0..$limit).
     * @throws \InvalidArgumentException On out-of-contract input.
     * @throws \RuntimeException On infrastructure failure (fail open).
     */
    public function prune_expired(int $now, int $limit = 100): int;

    /**
     * Number of live tracked records, for future global/site
     * caps. No enumeration is exposed.
     *
     * @throws \RuntimeException On infrastructure failure (fail open).
     */
    public function count(int $now): int;
}
