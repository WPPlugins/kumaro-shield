<?php

declare(strict_types=1);

namespace Kumaro\Shield\Module;

use Kumaro\Shield\Security\Runtime\SecurityRuntime;

/**
 * Narrow registration facade for the pre-boot phase (M1.2A seam).
 *
 * Extension code (including a future separately-packaged Pro
 * extension) interacts with this registrar — never with the raw
 * mutable registry and never with coordinator internals. It exposes
 * registration only: no lookup, no boot, no unregistration.
 *
 * After the registry is sealed at boot, every registration attempt
 * is rejected deterministically by the registry itself, so late
 * callbacks can never leave a module silently unbooted.
 */
final class ModuleRegistrar
{
    /**
     * @var ModuleRegistry
     */
    private $registry;

    public function __construct(ModuleRegistry $registry)
    {
        $this->registry = $registry;
    }

    /**
     * @throws \InvalidArgumentException When the module identifier is invalid.
     * @throws \LogicException When the identifier is taken or registration is late.
     */
    public function register_module(Module $module): void
    {
        $this->registry->register($module);
    }

    /**
     * Run a trusted provider's registration. Providers only register;
     * no module boots during this phase.
     *
     * @throws \InvalidArgumentException When a module identifier is invalid.
     * @throws \LogicException When an identifier is taken or registration is late.
     */
    public function register_provider(ModuleProvider $provider): void
    {
        $provider->register($this->registry);
    }

    /**
     * Run a runtime-aware provider's registration, handing it the
     * shared security runtime explicitly. A null runtime (only
     * possible outside a full WordPress runtime) is rejected loudly
     * instead of composing a partially functional pipeline.
     *
     * @throws \InvalidArgumentException When no runtime is available or an identifier is invalid.
     * @throws \LogicException When an identifier is taken or registration is late.
     */
    public function register_runtime_provider(RuntimeModuleProvider $provider, ?SecurityRuntime $runtime): void
    {
        if ($runtime === null) {
            throw new \InvalidArgumentException(
                'Runtime-aware module providers require a SecurityRuntime, which is unavailable outside a full WordPress runtime.'
            );
        }

        $provider->register($this->registry, $runtime);
    }
}
