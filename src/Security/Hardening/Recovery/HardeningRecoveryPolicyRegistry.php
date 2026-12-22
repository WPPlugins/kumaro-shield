<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Recovery;

/**
 * Explicit recovery-policy registry (M4.5 reasoning).
 *
 * Pre-constructed policies only, keyed by control identifier in
 * registration order. No discovery, no reflection, no class
 * strings, no service lookup, no wildcard fallback. Duplicate
 * registration fails loudly; unknown controls resolve to null
 * so callers stay conservative.
 */
final class HardeningRecoveryPolicyRegistry
{
    /**
     * @var array<string,HardeningRecoveryPolicy> Policies keyed by control identifier.
     */
    private $policies = [];

    /**
     * @var bool True once closed; further registration is rejected.
     */
    private $sealed = false;

    /**
     * @throws \InvalidArgumentException When the entry is not a recovery policy.
     * @throws \LogicException When registration is late or the control is already registered.
     */
    public function register(HardeningRecoveryPolicy $policy): void
    {
        if ($this->sealed) {
            throw new \LogicException(
                sprintf(
                    'Recovery policy "%s" cannot be registered after the registry was sealed.',
                    $policy->control_id() // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        $id = $policy->control_id();

        if (array_key_exists($id, $this->policies)) {
            throw new \LogicException(
                sprintf('Recovery policy "%s" is already registered.', $id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        $this->policies[$id] = $policy;
    }

    public function has(string $control_id): bool
    {
        return array_key_exists($control_id, $this->policies);
    }

    public function get(string $control_id): ?HardeningRecoveryPolicy
    {
        return isset($this->policies[$control_id]) ? $this->policies[$control_id] : null;
    }

    /**
     * Snapshot of registered policies in registration order.
     *
     * @return HardeningRecoveryPolicy[]
     */
    public function all(): array
    {
        return array_values($this->policies);
    }

    public function count(): int
    {
        return count($this->policies);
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
