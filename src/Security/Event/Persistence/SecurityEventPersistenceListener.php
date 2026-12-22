<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Event\Persistence;

use Kumaro\Shield\Security\Event\SecurityEvent;
use Kumaro\Shield\Security\Event\SecurityEventListener;

/**
 * Dispatcher-to-repository bridge (M2.2 foundation).
 *
 * Delegates directly to save(): privacy normalization lives inside
 * the repository, so every write path is covered by construction —
 * not by listener discipline. Repository exceptions propagate
 * untouched; under fail-visible dispatcher semantics a persistence
 * failure aborts dispatch loudly instead of silently losing events.
 */
final class SecurityEventPersistenceListener implements SecurityEventListener
{
    /**
     * @var SecurityEventRepository
     */
    private $repository;

    public function __construct(SecurityEventRepository $repository)
    {
        $this->repository = $repository;
    }

    public function handle(SecurityEvent $event): void
    {
        $this->repository->save($event);
    }
}
