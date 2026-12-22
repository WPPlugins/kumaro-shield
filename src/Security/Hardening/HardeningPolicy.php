<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening;

/**
 * Narrow desired-policy collection (M4.1 detection foundation).
 *
 * Immutable lookup of control identifier to desired state. It
 * describes intent and performs no inspection: WordPress access
 * inside policy objects is forbidden by construction — this class
 * accepts only pre-built value objects and offers no I/O seam.
 *
 * Unknown control identifiers resolve deterministically to null
 * (no policy), never to an invented default.
 */
final class HardeningPolicy
{
    /**
     * @var array<string,HardeningControlPolicy> Desired states keyed by control identifier.
     */
    private $policies;

    /**
     * @param array<mixed> $policies Pre-built policy entries; each one is validated.
     *
     * @throws \InvalidArgumentException When a non-policy entry is given.
     * @throws \LogicException When two policies share a control identifier.
     */
    public function __construct(array $policies = [])
    {
        $mapped = [];

        foreach ($policies as $policy) {
            if (!$policy instanceof HardeningControlPolicy) {
                throw new \InvalidArgumentException(
                    'Hardening policy entries must be HardeningControlPolicy instances.'
                );
            }

            $id = $policy->control_id();

            if (array_key_exists($id, $mapped)) {
                throw new \LogicException(
                    sprintf('Duplicate hardening policy for control "%s".', $id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }

            $mapped[$id] = $policy;
        }

        $this->policies = $mapped;
    }

    /**
     * Desired state for a control identifier, or null when no policy
     * exists for it. Deterministic: same input, same output.
     */
    public function desired_state_for(string $control_id): ?string
    {
        return isset($this->policies[$control_id])
            ? $this->policies[$control_id]->desired_state()
            : null;
    }

    public function has(string $control_id): bool
    {
        return array_key_exists($control_id, $this->policies);
    }

    /**
     * Snapshot of policies in construction order.
     *
     * @return HardeningControlPolicy[]
     */
    public function all(): array
    {
        return array_values($this->policies);
    }

    public function count(): int
    {
        return count($this->policies);
    }
}
