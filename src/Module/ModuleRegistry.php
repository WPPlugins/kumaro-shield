<?php

declare(strict_types=1);

namespace Kumaro\Shield\Module;

use Kumaro\Shield\Support\Identifier;

/**
 * Explicit module registry (M1.2 foundation).
 *
 * Holds already-instantiated modules in deterministic registration
 * order. It is not a service container: it never instantiates
 * modules, never discovers them (no directory scanning, no
 * reflection, no autoload probing), and performs no database or
 * option reads — registration is explicit and cheap.
 *
 * Programmer errors fail visibly: duplicate identifiers throw
 * LogicException, invalid identifiers throw InvalidArgumentException.
 * Once sealed at boot, any further registration throws LogicException
 * instead of silently accepting a module that would never boot.
 * Exceptions are never suppressed here; module identifiers originate
 * from project code, never from user-controlled data.
 */
final class ModuleRegistry
{
    /**
     * Identifier shape: lowercase letters, digits, underscores, max 64 chars.
     * Single-sourced from the shared Identifier rules (M2.1).
     */
    public const ID_PATTERN = Identifier::PATTERN;

    /**
     * @var array<string,Module> Modules keyed by identifier (insertion-ordered).
     */
    private $modules = [];

    /**
     * @var bool True once the boot phase has started; registration is then closed.
     */
    private $sealed = false;

    /**
     * @throws \LogicException When registration is late (registry sealed).
     * @throws \InvalidArgumentException When the identifier is invalid.
     * @throws \LogicException When the identifier is already registered.
     */
    public function register(Module $module): void
    {
        if ($this->sealed) {
            throw new \LogicException(
                sprintf(
                    'Kumaro Shield module "%s" cannot be registered after boot. Register modules during the pre-boot registration phase.',
                    $module->id() // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        $id = $module->id();

        self::assert_valid_id($id);

        if (array_key_exists($id, $this->modules)) {
            throw new \LogicException(
                sprintf('Kumaro Shield module "%s" is already registered.', $id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        $this->modules[$id] = $module;
    }

    public function has(string $id): bool
    {
        return array_key_exists($id, $this->modules);
    }

    /**
     * Look up a module by identifier, or null when unknown.
     */
    public function get(string $id): ?Module
    {
        return $this->modules[$id] ?? null;
    }

    /**
     * Snapshot of registered modules in registration order.
     * The returned array is a copy; mutating it cannot affect the registry.
     *
     * @return Module[]
     */
    public function all(): array
    {
        return array_values($this->modules);
    }

    public function count(): int
    {
        return count($this->modules);
    }

    /**
     * Close registration permanently. Called by the Plugin coordinator
     * when the module boot phase starts. Idempotent.
     */
    public function seal(): void
    {
        $this->sealed = true;
    }

    public function is_sealed(): bool
    {
        return $this->sealed;
    }

    /**
     * @throws \InvalidArgumentException When the identifier is invalid.
     */
    public static function assert_valid_id(string $id): void
    {
        Identifier::assert_valid($id, 'module identifier');
    }
}
