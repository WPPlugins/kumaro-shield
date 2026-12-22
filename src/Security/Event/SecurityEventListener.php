<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Event;

/**
 * Trusted security-event listener contract (M2.1 foundation).
 *
 * Listeners observe dispatched events for future persistence, risk,
 * alerts or reporting. Synchronous only: no async, no queues, no
 * priorities in M2.1. A listener must never dispatch-track state it
 * cannot keep consistent — nested dispatch is synchronous and
 * deterministic (see InMemorySecurityEventDispatcher).
 */
interface SecurityEventListener
{
    public function handle(SecurityEvent $event): void;
}
