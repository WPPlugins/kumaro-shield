<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Runtime;

use Kumaro\Shield\Security\Event\InMemorySecurityEventDispatcher;
use Kumaro\Shield\Security\Event\Persistence\SecurityEventPruner;
use Kumaro\Shield\Security\Event\Persistence\SecurityEventRepository;

/**
 * Shared security runtime (M2.3 composition).
 *
 * One immutable coordination object per Kumaro Shield runtime,
 * holding the event pipeline its modules share: dispatcher (with
 * the persistence listener already registered), repository and
 * pruner. Fixed typed members only — never a generic container,
 * never string lookup, never global state. Future trusted modules
 * receive this object explicitly before they boot.
 */
final class SecurityRuntime
{
    /**
     * @var InMemorySecurityEventDispatcher
     */
    private $dispatcher;

    /**
     * @var SecurityEventRepository
     */
    private $repository;

    /**
     * @var SecurityEventPruner
     */
    private $pruner;

    public function __construct(
        InMemorySecurityEventDispatcher $dispatcher,
        SecurityEventRepository $repository,
        SecurityEventPruner $pruner
    ) {
        $this->dispatcher = $dispatcher;
        $this->repository = $repository;
        $this->pruner     = $pruner;
    }

    public function dispatcher(): InMemorySecurityEventDispatcher
    {
        return $this->dispatcher;
    }

    public function repository(): SecurityEventRepository
    {
        return $this->repository;
    }

    public function pruner(): SecurityEventPruner
    {
        return $this->pruner;
    }
}
