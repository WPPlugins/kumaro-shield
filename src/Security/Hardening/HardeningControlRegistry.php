<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening;

use Kumaro\Shield\Support\Identifier;

/**
 * Deterministic hardening-control registry (M4.1 detection foundation).
 *
 * Holds pre-constructed controls in registration order, in the spirit
 * of the M1 module registry: explicit registration only, no
 * filesystem discovery, no reflection, no class-string plugin
 * system, no I/O. Duplicate identifiers are rejected loudly;
 * sealing closes registration permanently.
 */
final class HardeningControlRegistry
{
    /**
     * Identifier shape: shared project-identifier rules (M2.1).
     */
    public const ID_PATTERN = Identifier::PATTERN;

    /**
     * @var array<string,HardeningControl> Controls keyed by identifier (insertion-ordered).
     */
    private $controls = [];

    /**
     * @var bool True once closed; further registration is rejected.
     */
    private $sealed = false;

    /**
     * @throws \LogicException When registration is late (registry sealed).
     * @throws \InvalidArgumentException When the identifier is invalid.
     * @throws \LogicException When the identifier is already registered.
     */
    public function register(HardeningControl $control): void
    {
        if ($this->sealed) {
            throw new \LogicException(
                sprintf(
                    'Hardening control "%s" cannot be registered after the registry was sealed.',
                    $control->id() // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        self::assert_valid_id($control->id());

        if (array_key_exists($control->id(), $this->controls)) {
            throw new \LogicException(
                sprintf('Hardening control "%s" is already registered.', $control->id()) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        $this->controls[$control->id()] = $control;
    }

    public function has(string $id): bool
    {
        return array_key_exists($id, $this->controls);
    }

    public function get(string $id): ?HardeningControl
    {
        return $this->controls[$id] ?? null;
    }

    /**
     * Snapshot of registered controls in registration order.
     * The returned array is a copy; mutating it cannot affect the registry.
     *
     * @return HardeningControl[]
     */
    public function all(): array
    {
        return array_values($this->controls);
    }

    public function count(): int
    {
        return count($this->controls);
    }

    /**
     * Close registration permanently. Idempotent.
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
        Identifier::assert_valid($id, 'hardening control identifier');
    }
}
