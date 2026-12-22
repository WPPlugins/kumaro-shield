<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

/**
 * Execution eligibility for one remediation plan (M4.3 safety).
 *
 * This is deliberately separate from plan status and capability:
 * a READY + SUPPORTED manual plan is complete but NOT
 * automatically executable. Only AUTOMATIC may reach a mutation
 * adapter, and only through the explicit allowlist.
 *
 * - automatic: explicitly approved as safely executable.
 * - manual_only: valid plan, human execution only.
 * - not_required: already compliant.
 * - unsupported: no safe execution strategy exists.
 * - blocked: a strategy exists but preconditions fail now.
 * - indeterminate: execution safety cannot be established.
 */
final class HardeningExecutionEligibility
{
    public const AUTOMATIC     = 'automatic';
    public const MANUAL_ONLY   = 'manual_only';
    public const NOT_REQUIRED  = 'not_required';
    public const UNSUPPORTED   = 'unsupported';
    public const BLOCKED       = 'blocked';
    public const INDETERMINATE = 'indeterminate';

    /**
     * @var array<string,int> Eligibility value to deterministic rank.
     */
    private const RANKS = [
        self::AUTOMATIC     => 0,
        self::MANUAL_ONLY   => 1,
        self::NOT_REQUIRED  => 2,
        self::UNSUPPORTED   => 3,
        self::BLOCKED       => 4,
        self::INDETERMINATE => 5,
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

    public static function automatic(): self
    {
        return new self(self::AUTOMATIC, self::RANKS[self::AUTOMATIC]);
    }

    public static function manual_only(): self
    {
        return new self(self::MANUAL_ONLY, self::RANKS[self::MANUAL_ONLY]);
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
            self::AUTOMATIC,
            self::MANUAL_ONLY,
            self::NOT_REQUIRED,
            self::UNSUPPORTED,
            self::BLOCKED,
            self::INDETERMINATE,
        ];
    }

    /**
     * @throws \InvalidArgumentException When the value is not a known eligibility.
     */
    public static function from_string(string $value): self
    {
        if (!isset(self::RANKS[$value])) {
            throw new \InvalidArgumentException(
                sprintf('Invalid execution eligibility "%s". Use automatic, manual_only, not_required, unsupported, blocked or indeterminate.', $value) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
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

    public function is_automatic(): bool
    {
        return $this->value === self::AUTOMATIC;
    }

    public function equals(HardeningExecutionEligibility $other): bool
    {
        return $this->value === $other->value;
    }
}
