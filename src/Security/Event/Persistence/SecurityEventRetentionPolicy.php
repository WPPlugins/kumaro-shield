<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Event\Persistence;

/**
 * Retention policy contract (M2.2 foundation).
 *
 * Computes the cutoff instant for a given "now" — never the current
 * time itself, so policies stay deterministic and unit-testable.
 * The duration value remains runtime configuration (constructor),
 * never schema: retention can change without migrations. No
 * plan-based tiers in M2.2; no settings UI.
 */
interface SecurityEventRetentionPolicy
{
    /**
     * Events with occurred_at strictly before the cutoff are prunable.
     */
    public function cutoff(\DateTimeImmutable $now): \DateTimeImmutable;
}
