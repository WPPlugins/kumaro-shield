<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Event;

/**
 * Deterministic synchronous in-memory dispatcher (M2.1 foundation).
 *
 * Internal trusted pipeline with explicit semantics:
 * - listeners register explicitly (no discovery, reflection, hooks, DB, HTTP);
 * - registration order is preserved; each listener receives each event once;
 * - registering the SAME instance twice throws LogicException — duplicate
 *   audit/security processing must never happen silently. Distinct
 *   instances (even of one class) are independent subscribers, so no
 *   contract change was needed: identity is object identity;
 * - listener exceptions propagate immediately (fail-visible): later
 *   listeners are NOT called after a failure, so no misleading success
 *   guarantees exist. Nothing is caught, retried or swallowed;
 * - nested dispatch is allowed and deterministic: dispatch() iterates a
 *   snapshot, so a listener registered mid-dispatch does not receive the
 *   in-flight event, while a nested dispatch() sees the registry as of
 *   its own start;
 * - WordPress-independent: zero global function calls.
 */
final class InMemorySecurityEventDispatcher implements SecurityEventDispatcher
{
    /**
     * @var array<int,SecurityEventListener> Listeners keyed by object ID (insertion-ordered).
     */
    private $listeners = [];

    /**
     * @throws \LogicException When the same listener instance is already registered.
     */
    public function add_listener(SecurityEventListener $listener): void
    {
        $id = spl_object_id($listener);

        if (isset($this->listeners[$id])) {
            throw new \LogicException('Security event listener is already registered.');
        }

        $this->listeners[$id] = $listener;
    }

    public function dispatch(SecurityEvent $event): void
    {
        $listeners = array_values($this->listeners);

        foreach ($listeners as $listener) {
            $listener->handle($event);
        }
    }

    public function count_listeners(): int
    {
        return count($this->listeners);
    }
}
