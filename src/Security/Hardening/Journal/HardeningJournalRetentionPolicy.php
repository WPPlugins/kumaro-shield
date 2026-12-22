<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Journal;

/**
 * Journal retention-policy contract (M4.4 foundation).
 *
 * Narrow on purpose: given now, answer the cutoff instant.
 * Completed records finished strictly before the cutoff are
 * eligible for pruning; incomplete records are never eligible
 * regardless of age.
 */
interface HardeningJournalRetentionPolicy
{
    public function cutoff(\DateTimeImmutable $now): \DateTimeImmutable;
}
