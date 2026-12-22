<?php

declare(strict_types=1);

namespace Kumaro\Shield\Module;

/**
 * Trusted module provider contract (M1.2A registration seam).
 *
 * A provider contributes already-constructed modules to the registry
 * during the pre-boot registration phase. Kept to the single member
 * M1.2A requires: no boot, no lifecycle, no discovery.
 *
 * Providers originate from trusted project/extension code only —
 * never from request data, options, filenames, or remote sources.
 */
interface ModuleProvider
{
    /**
     * Register this provider's modules. Must not boot modules and
     * must not perform I/O; registration is explicit and cheap.
     */
    public function register(ModuleRegistry $registry): void;
}
