<?php

declare(strict_types=1);

namespace Kumaro\Shield;

use Kumaro\Shield\Module\ModuleRegistry;

/**
 * Central plugin coordinator (M1.1 foundation, M1.2 module integration).
 *
 * Responsibility is limited to coordinating initialization:
 * preventing duplicate booting, registering M1.1-level hooks, and
 * booting explicitly registered bounded modules exactly once, in
 * registration order.
 *
 * This class intentionally contains no security/business logic and must
 * not become a god class or a service container. Modules are
 * registered explicitly on the registry before boot — never
 * discovered, never instantiated here.
 */
final class Plugin
{
    /**
     * @var string Plugin version, injected from the bootstrap constant.
     */
    private $version;

    /**
     * @var string Main plugin file path, injected from the bootstrap constant.
     */
    private $file;

    /**
     * @var ModuleRegistry Explicitly registered bounded modules.
     */
    private $registry;

    /**
     * @var bool Instance-level duplicate-boot guard.
     */
    private $booted = false;

    public function __construct(string $version, string $file, ?ModuleRegistry $registry = null)
    {
        $this->version  = $version;
        $this->file     = $file;
        $this->registry = $registry ?? new ModuleRegistry();
    }

    /**
     * Boot the plugin exactly once.
     *
     * Safe to call multiple times; subsequent calls are no-ops.
     * Heavy work is never done here — only a single in-order pass
     * over explicitly registered modules. Modules must be
     * registered before boot; boot() never runs twice, so modules
     * boot exactly once.
     *
     * No M1.1-level hooks remain: translations load through
     * WordPress.org language packs (no bundled languages/
     * directory), so no init-time textdomain call exists.
     */
    public function boot(): void
    {
        if ($this->booted) {
            return;
        }

        $this->booted = true;
        $this->boot_modules();
    }

    public function is_booted(): bool
    {
        return $this->booted;
    }

    public function get_version(): string
    {
        return $this->version;
    }

    public function get_file(): string
    {
        return $this->file;
    }

    /**
     * Explicit module registration point. Registration is cheap and
     * performs no I/O; modules boot (once, in order) when boot() runs.
     */
    public function get_registry(): ModuleRegistry
    {
        return $this->registry;
    }

    /**
     * Boot each registered module once, in registration order.
     * Runs at most once per Plugin instance (see boot() guard).
     * The registry is sealed first so late registration attempts
     * fail deterministically instead of being silently ignored.
     */
    private function boot_modules(): void
    {
        $this->registry->seal();

        foreach ($this->registry->all() as $module) {
            $module->boot();
        }
    }
}
