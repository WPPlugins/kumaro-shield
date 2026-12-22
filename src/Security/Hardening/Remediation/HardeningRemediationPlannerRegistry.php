<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

/**
 * Deterministic remediation-planner registry (M4.2 planning).
 *
 * Holds pre-constructed planners keyed by control identifier, in
 * registration order. Explicit registration only — no
 * reflection, no filesystem discovery, no class-string loading,
 * no I/O. Duplicate control identifiers are rejected loudly, and
 * sealing closes registration permanently. Separate from the
 * control registry on purpose: controls and planners evolve
 * independently.
 */
final class HardeningRemediationPlannerRegistry
{
    /**
     * @var array<string,HardeningRemediationPlanner> Planners keyed by control identifier (insertion-ordered).
     */
    private $planners = [];

    /**
     * @var bool True once closed; further registration is rejected.
     */
    private $sealed = false;

    /**
     * @throws \LogicException When registration is late (registry sealed).
     * @throws \LogicException When the control identifier is already registered.
     */
    public function register(HardeningRemediationPlanner $planner): void
    {
        if ($this->sealed) {
            throw new \LogicException(
                sprintf(
                    'Remediation planner for "%s" cannot be registered after the registry was sealed.',
                    $planner->control_id() // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        if (array_key_exists($planner->control_id(), $this->planners)) {
            throw new \LogicException(
                sprintf('Remediation planner for "%s" is already registered.', $planner->control_id()) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        $this->planners[$planner->control_id()] = $planner;
    }

    public function has(string $control_id): bool
    {
        return array_key_exists($control_id, $this->planners);
    }

    public function get(string $control_id): ?HardeningRemediationPlanner
    {
        return $this->planners[$control_id] ?? null;
    }

    /**
     * Snapshot of registered planners in registration order.
     * The returned array is a copy; mutating it cannot affect the registry.
     *
     * @return HardeningRemediationPlanner[]
     */
    public function all(): array
    {
        return array_values($this->planners);
    }

    public function count(): int
    {
        return count($this->planners);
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
}
