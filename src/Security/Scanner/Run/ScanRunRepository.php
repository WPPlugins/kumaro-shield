<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

/**
 * Scan-run persistence port (M5.3 foundation).
 *
 * Version compare-and-swap plus lease token/generation checks are
 * the duplicate-worker and stale-write defense. M5.3 ships only the
 * in-memory implementation; M5.10 adds the durable WordPress port
 * (same contract, atomic conditional writes): `new DB tables = 1`
 * (scan runs only), `new migrations = 1`.
 */
interface ScanRunRepository
{
    /**
     * Persist a new run. Refuses duplicates (same id) and refuses
     * a second active run over the same scope with SCOPE_BUSY —
     * the single-active gate is enforced here, atomically, so
     * concurrent starters cannot duplicate full-site work.
     *
     * @throws ScanRunException On duplicate identifiers or a busy scope.
     */
    public function create(ScanRun $run): void;

    public function get(string $id): ?ScanRun;

    /**
     * Store guarded by expected version AND the held lease: a stored
     * live lease requires matching token/generation on the incoming
     * run, so a stale worker cannot overwrite newer state.
     *
     * @throws ScanRunException STATE_CONFLICT / LEASE_STALE / RUN_NOT_FOUND.
     */
    public function save(ScanRun $run, int $expected_version): void;

    /**
     * Install a lease when none is live (absent, expired, or
     * idempotent same-token re-acquire). A live foreign lease
     * refuses with LEASE_BUSY.
     *
     * @throws ScanRunException LEASE_BUSY / STATE_CONFLICT / RUN_NOT_FOUND.
     */
    public function acquire_lease(string $id, ScanLease $lease, int $expected_version): void;

    /**
     * Clear a held lease. Idempotent when none is held; stale
     * token/generation refuses with LEASE_STALE.
     *
     * @throws ScanRunException LEASE_STALE / STATE_CONFLICT / RUN_NOT_FOUND.
     */
    public function release_lease(string $id, string $token, int $generation, int $expected_version): void;

    /**
     * Extend a held lease without changing its identity.
     *
     * @throws ScanRunException LEASE_STALE / STATE_CONFLICT / RUN_NOT_FOUND.
     */
    public function renew_lease(string $id, ScanLease $lease, int $expected_version): void;

    /**
     * Terminal CANCELLED from QUEUED / RUNNING / PAUSED; already
     * CANCELLED returns as-is (idempotent). Finished states refuse.
     *
     * @throws ScanRunException STATE_CONFLICT / RUN_NOT_FOUND.
     */
    public function cancel(string $id, int $expected_version): ScanRun;

    /**
     * The single active run (QUEUED / RUNNING / PAUSED) for an
     * exact scope, or null when none exists. The manual-start
     * single-active-full-scan gate reads this: one active FULL
     * scan per scope, never duplicates.
     */
    public function find_active_for_scope(ScanScope $scope): ?ScanRun;

    /**
     * Bounded resumable listing for continuation recovery
     * (manual recovery, server-cron trigger): PAUSED runs only,
     * at most $limit entries.
     *
     * @param int $limit 1..100.
     *
     * @return ScanRun[]
     *
     * @throws ScanRunException On out-of-bound limits.
     */
    public function find_resumable(int $limit): array;
}
