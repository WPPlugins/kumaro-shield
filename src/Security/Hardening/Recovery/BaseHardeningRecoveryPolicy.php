<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Recovery;

use Kumaro\Shield\Security\Hardening\Execution\HardeningBeforeState;
use Kumaro\Shield\Support\Identifier;

/**
 * Shared exact-match reconciliation plumbing (M4.5 reasoning).
 *
 * Concrete policies fix one control identifier, one before-state
 * key, the exact before values that may be trusted, the exact
 * desired codes that are known, the eligibility, and the unsafe
 * flag. Comparison is strict string equality only: no fuzzy
 * matching, no type juggling, no unknown-key tolerance.
 */
abstract class BaseHardeningRecoveryPolicy implements HardeningRecoveryPolicy
{
    /**
     * @var string
     */
    private $control_id;

    /**
     * @var string
     */
    private $before_key;

    /**
     * @var array<int,string> Exact before values that may be trusted.
     */
    private $allowed_before_values;

    /**
     * @var array<int,string> Exact desired codes that are known.
     */
    private $allowed_desired_values;

    /**
     * @var HardeningRecoveryEligibility
     */
    private $eligibility;

    /**
     * @var bool
     */
    private $unsafe;

    /**
     * @param array<mixed> $allowed_before_values Exact before values that may be trusted.
     * @param array<mixed> $allowed_desired_values Exact desired codes that are known.
     *
     * @throws \InvalidArgumentException When any identifier or value list is malformed.
     */
    protected function __construct(
        string $control_id,
        string $before_key,
        array $allowed_before_values,
        array $allowed_desired_values,
        HardeningRecoveryEligibility $eligibility,
        bool $unsafe
    ) {
        Identifier::assert_valid($control_id, 'recovery policy control identifier');
        Identifier::assert_valid($before_key, 'recovery policy before-state key');

        if (count($allowed_before_values) === 0) {
            throw new \InvalidArgumentException(
                sprintf('Recovery policy for "%s" requires at least one trusted before value.', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        foreach ($allowed_before_values as $value) {
            if (!is_string($value) || $value === '' || strlen($value) > 120) {
                throw new \InvalidArgumentException(
                    sprintf('Invalid recovery before value for "%s". Use 1-120 character strings.', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }
        }

        if (count($allowed_desired_values) === 0) {
            throw new \InvalidArgumentException(
                sprintf('Recovery policy for "%s" requires at least one known desired code.', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        foreach ($allowed_desired_values as $value) {
            if (!is_string($value) || $value === '' || strlen($value) > 120) {
                throw new \InvalidArgumentException(
                    sprintf('Invalid recovery desired code for "%s". Use 1-120 character strings.', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }
        }

        $this->control_id            = $control_id;
        $this->before_key            = $before_key;
        $this->allowed_before_values = array_values($allowed_before_values);
        $this->allowed_desired_values = array_values($allowed_desired_values);
        $this->eligibility           = $eligibility;
        $this->unsafe                = $unsafe;
    }

    public function control_id(): string
    {
        return $this->control_id;
    }

    public function matches_before(string $current_state_code, HardeningBeforeState $before_state): ?bool
    {
        if ($before_state->control_id() !== $this->control_id) {
            return null;
        }

        $values = $before_state->values();

        if (count($values) !== 1) {
            return null;
        }

        if (!array_key_exists($this->before_key, $values)) {
            return null;
        }

        $stored = $values[$this->before_key];

        if (!in_array($stored, $this->allowed_before_values, true)) {
            return null;
        }

        return $current_state_code === $stored;
    }

    public function matches_desired(string $current_state_code, string $desired_state_code): ?bool
    {
        if (!in_array($desired_state_code, $this->allowed_desired_values, true)) {
            return null;
        }

        return $current_state_code === $desired_state_code;
    }

    public function eligibility(): HardeningRecoveryEligibility
    {
        return $this->eligibility;
    }

    public function is_unsafe(): bool
    {
        return $this->unsafe;
    }
}
