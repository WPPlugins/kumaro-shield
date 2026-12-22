<?php

declare(strict_types=1);

namespace Kumaro\Shield\Module;

use Kumaro\Shield\Security\Runtime\SecurityRuntime;

/**
 * Runtime-aware trusted module provider contract (M2.3 seam).
 *
 * Extends the M1.2A provider model for future modules that need
 * shared security dependencies: alongside the registry, providers
 * receive the composed SecurityRuntime (dispatcher, repository,
 * pruner) explicitly — never via globals, singletons or lookup.
 * Registration only; modules must not boot here. A separately
 * packaged future extension uses the same contract through the
 * existing registration action.
 */
interface RuntimeModuleProvider
{
    /**
     * Register this provider's modules with explicit runtime access.
     * Must not boot modules and must not perform I/O.
     */
    public function register(ModuleRegistry $registry, SecurityRuntime $runtime): void;
}
