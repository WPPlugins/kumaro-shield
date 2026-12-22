<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Event;

/**
 * Security-event dispatcher contract (M2.1 foundation).
 *
 * Narrow on purpose: security events only, never generic mixed
 * payloads. Implementations must document ordering, duplicate and
 * failure semantics explicitly.
 */
interface SecurityEventDispatcher
{
    public function dispatch(SecurityEvent $event): void;
}
