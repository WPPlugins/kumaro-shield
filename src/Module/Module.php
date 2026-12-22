<?php

declare(strict_types=1);

namespace Kumaro\Shield\Module;

/**
 * Contract for bounded Kumaro Shield modules (M1.2 foundation).
 *
 * Kept to the two members M1.2 actually requires: a stable
 * project-controlled identifier and a boot entry point. No
 * activate/deactivate/enable/disable/shutdown members are added
 * speculatively.
 */
interface Module
{
    /**
     * Stable identifier controlled by the project (never a display
     * label, never the class name by default). Lowercase letters,
     * digits and underscores only; enforced by ModuleRegistry.
     */
    public function id(): string;

    /**
     * Boot the module. Invoked exactly once by the Plugin coordinator,
     * in registration order. Must be side-effect disciplined: register
     * hooks and defer work, never perform scans or I/O eagerly.
     */
    public function boot(): void;
}
