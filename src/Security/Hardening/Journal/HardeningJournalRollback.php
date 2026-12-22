<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Journal;

/**
 * Rollback outcomes (M4.4 foundation).
 *
 * Kept separate from verification on purpose: a mutation that
 * failed before changing state records NOT_ATTEMPTED, which
 * must never be confused with a restore that ran and failed.
 */
final class HardeningJournalRollback
{
    public const NOT_REQUIRED  = 'not_required';
    public const NOT_ATTEMPTED = 'not_attempted';
    public const SUCCEEDED     = 'succeeded';
    public const FAILED        = 'failed';

    /**
     * @var array<string,int> Value to deterministic rank.
     */
    private const RANKS = [
        self::NOT_REQUIRED  => 0,
        self::NOT_ATTEMPTED => 1,
        self::SUCCEEDED     => 2,
        self::FAILED        => 3,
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

    public static function not_required(): self
    {
        return new self(self::NOT_REQUIRED, self::RANKS[self::NOT_REQUIRED]);
    }

    public static function not_attempted(): self
    {
        return new self(self::NOT_ATTEMPTED, self::RANKS[self::NOT_ATTEMPTED]);
    }

    public static function succeeded(): self
    {
        return new self(self::SUCCEEDED, self::RANKS[self::SUCCEEDED]);
    }

    public static function failed(): self
    {
        return new self(self::FAILED, self::RANKS[self::FAILED]);
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::NOT_REQUIRED,
            self::NOT_ATTEMPTED,
            self::SUCCEEDED,
            self::FAILED,
        ];
    }

    /**
     * @throws \InvalidArgumentException When the value is not a known rollback outcome.
     */
    public static function from_string(string $value): self
    {
        if (!isset(self::RANKS[$value])) {
            throw new \InvalidArgumentException(
                sprintf('Invalid journal rollback "%s".', $value) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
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

    public function equals(HardeningJournalRollback $other): bool
    {
        return $this->value === $other->value;
    }
}
