<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

/**
 * Bounded lockout-state contract (M3.2 enforcement state).
 *
 * One record per network identity at most — reads and writes are
 * single-key operations, never scans. Deliberately NOT a generic
 * cache: two methods, lockout records in, lockout records out.
 */
interface LockoutStore
{
    /**
     * Current lockout record, or null when absent/expired-untracked.
     *
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On state-read failure.
     */
    public function read_lockout(string $network_key): ?LockoutState;

    /**
     * Persist a lockout record (overwrites any prior record for the key).
     *
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On state-write failure.
     */
    public function write_lockout(string $network_key, LockoutState $state): void;
}
