<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Recovery;

/**
 * Recovery-analysis classification (M4.5 reasoning foundation).
 *
 * A conservative, read-only verdict over one incomplete journal
 * entry plus a fresh live inspection. Values are probabilistic
 * on purpose: a STARTED record never proves that a mutation
 * happened, so APPLIED-style certainty is unrepresentable here.
 *
 * - no_action_needed: live state clearly meets desired policy.
 * - likely_applied: evidence strongly suggests the change took.
 * - likely_not_applied: evidence strongly suggests it never took.
 * - state_diverged: live state matches neither before nor desired.
 * - unsafe_to_recover: readable evidence, but recovery would be risky.
 * - indeterminate: state cannot be read or compared reliably.
 */
final class HardeningRecoveryClassification
{
    public const NO_ACTION_NEEDED   = 'no_action_needed';
    public const LIKELY_APPLIED     = 'likely_applied';
    public const LIKELY_NOT_APPLIED = 'likely_not_applied';
    public const STATE_DIVERGED     = 'state_diverged';
    public const UNSAFE_TO_RECOVER  = 'unsafe_to_recover';
    public const INDETERMINATE      = 'indeterminate';

    /**
     * @var array<string,int> Value to deterministic rank.
     */
    private const RANKS = [
        self::NO_ACTION_NEEDED   => 0,
        self::LIKELY_APPLIED     => 1,
        self::LIKELY_NOT_APPLIED => 2,
        self::STATE_DIVERGED     => 3,
        self::UNSAFE_TO_RECOVER  => 4,
        self::INDETERMINATE      => 5,
    ];

    /**
     * @var string
     */
    private $value;

    /**
     * @var int
     */
    private $rank;

    private function __construct(string $value, int $rank)
    {
        $this->value = $value;
        $this->rank  = $rank;
    }

    public static function no_action_needed(): self
    {
        return new self(self::NO_ACTION_NEEDED, self::RANKS[self::NO_ACTION_NEEDED]);
    }

    public static function likely_applied(): self
    {
        return new self(self::LIKELY_APPLIED, self::RANKS[self::LIKELY_APPLIED]);
    }

    public static function likely_not_applied(): self
    {
        return new self(self::LIKELY_NOT_APPLIED, self::RANKS[self::LIKELY_NOT_APPLIED]);
    }

    public static function state_diverged(): self
    {
        return new self(self::STATE_DIVERGED, self::RANKS[self::STATE_DIVERGED]);
    }

    public static function unsafe_to_recover(): self
    {
        return new self(self::UNSAFE_TO_RECOVER, self::RANKS[self::UNSAFE_TO_RECOVER]);
    }

    public static function indeterminate(): self
    {
        return new self(self::INDETERMINATE, self::RANKS[self::INDETERMINATE]);
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::NO_ACTION_NEEDED,
            self::LIKELY_APPLIED,
            self::LIKELY_NOT_APPLIED,
            self::STATE_DIVERGED,
            self::UNSAFE_TO_RECOVER,
            self::INDETERMINATE,
        ];
    }

    /**
     * @throws \InvalidArgumentException When the value is not a known classification.
     */
    public static function from_string(string $value): self
    {
        if (!isset(self::RANKS[$value])) {
            throw new \InvalidArgumentException(
                sprintf('Invalid recovery classification "%s".', $value) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        return new self($value, self::RANKS[$value]);
    }

    public function value(): string
    {
        return $this->value;
    }

    public function rank(): int
    {
        return $this->rank;
    }

    public function equals(HardeningRecoveryClassification $other): bool
    {
        return $this->value === $other->value;
    }
}
