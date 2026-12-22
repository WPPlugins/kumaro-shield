<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

/**
 * Execution-result statuses (M4.3 safety).
 *
 * Every status the executor can report: applied only after a
 * verified write; not_required when fresh state already meets
 * policy; stale when the world moved since planning; blocked /
 * unsupported / indeterminate for guarded refusals; failed for
 * a write that did not take; rolled_back after exactly one
 * bounded restore; rollback_failed when even the restore failed.
 */
final class HardeningExecutionStatus
{
    public const APPLIED        = 'applied';
    public const NOT_REQUIRED   = 'not_required';
    public const BLOCKED        = 'blocked';
    public const STALE          = 'stale';
    public const UNSUPPORTED    = 'unsupported';
    public const INDETERMINATE  = 'indeterminate';
    public const FAILED         = 'failed';
    public const ROLLED_BACK    = 'rolled_back';
    public const ROLLBACK_FAILED = 'rollback_failed';

    /**
     * @var array<string,int> Status value to deterministic rank.
     */
    private const RANKS = [
        self::APPLIED         => 0,
        self::NOT_REQUIRED    => 1,
        self::BLOCKED         => 2,
        self::STALE           => 3,
        self::UNSUPPORTED     => 4,
        self::INDETERMINATE   => 5,
        self::FAILED          => 6,
        self::ROLLED_BACK     => 7,
        self::ROLLBACK_FAILED => 8,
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

    public static function applied(): self
    {
        return new self(self::APPLIED, self::RANKS[self::APPLIED]);
    }

    public static function not_required(): self
    {
        return new self(self::NOT_REQUIRED, self::RANKS[self::NOT_REQUIRED]);
    }

    public static function blocked(): self
    {
        return new self(self::BLOCKED, self::RANKS[self::BLOCKED]);
    }

    public static function stale(): self
    {
        return new self(self::STALE, self::RANKS[self::STALE]);
    }

    public static function unsupported(): self
    {
        return new self(self::UNSUPPORTED, self::RANKS[self::UNSUPPORTED]);
    }

    public static function indeterminate(): self
    {
        return new self(self::INDETERMINATE, self::RANKS[self::INDETERMINATE]);
    }

    public static function failed(): self
    {
        return new self(self::FAILED, self::RANKS[self::FAILED]);
    }

    public static function rolled_back(): self
    {
        return new self(self::ROLLED_BACK, self::RANKS[self::ROLLED_BACK]);
    }

    public static function rollback_failed(): self
    {
        return new self(self::ROLLBACK_FAILED, self::RANKS[self::ROLLBACK_FAILED]);
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::APPLIED,
            self::NOT_REQUIRED,
            self::BLOCKED,
            self::STALE,
            self::UNSUPPORTED,
            self::INDETERMINATE,
            self::FAILED,
            self::ROLLED_BACK,
            self::ROLLBACK_FAILED,
        ];
    }

    /**
     * @throws \InvalidArgumentException When the value is not a known execution status.
     */
    public static function from_string(string $value): self
    {
        if (!isset(self::RANKS[$value])) {
            throw new \InvalidArgumentException(
                sprintf('Invalid execution status "%s".', $value) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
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

    public function equals(HardeningExecutionStatus $other): bool
    {
        return $this->value === $other->value;
    }
}
