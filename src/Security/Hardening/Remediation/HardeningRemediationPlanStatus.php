<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

/**
 * Deterministic remediation-plan status (M4.2 planning).
 *
 * - ready: the proposal is complete and every precondition is
 *   satisfied. Ready never implies a change was executed.
 * - not_required: the assessment is already compliant.
 * - unsupported: no safe remediation is defined for this control.
 * - blocked: a strategy exists but a required precondition is not
 *   met.
 * - indeterminate: planning could not safely establish enough
 *   information (including planner failures and missing planners).
 */
final class HardeningRemediationPlanStatus
{
    public const READY         = 'ready';
    public const NOT_REQUIRED  = 'not_required';
    public const UNSUPPORTED   = 'unsupported';
    public const BLOCKED       = 'blocked';
    public const INDETERMINATE = 'indeterminate';

    /**
     * @var array<string,int> Status value to deterministic rank.
     */
    private const RANKS = [
        self::READY         => 0,
        self::NOT_REQUIRED  => 1,
        self::UNSUPPORTED   => 2,
        self::BLOCKED       => 3,
        self::INDETERMINATE => 4,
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

    public static function ready(): self
    {
        return new self(self::READY, self::RANKS[self::READY]);
    }

    public static function not_required(): self
    {
        return new self(self::NOT_REQUIRED, self::RANKS[self::NOT_REQUIRED]);
    }

    public static function unsupported(): self
    {
        return new self(self::UNSUPPORTED, self::RANKS[self::UNSUPPORTED]);
    }

    public static function blocked(): self
    {
        return new self(self::BLOCKED, self::RANKS[self::BLOCKED]);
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
            self::READY,
            self::NOT_REQUIRED,
            self::UNSUPPORTED,
            self::BLOCKED,
            self::INDETERMINATE,
        ];
    }

    /**
     * @throws \InvalidArgumentException When the value is not a known plan status.
     */
    public static function from_string(string $value): self
    {
        if (!isset(self::RANKS[$value])) {
            throw new \InvalidArgumentException(
                sprintf('Invalid remediation plan status "%s". Use ready, not_required, unsupported, blocked or indeterminate.', $value) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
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

    public function equals(HardeningRemediationPlanStatus $other): bool
    {
        return $this->value === $other->value;
    }
}
