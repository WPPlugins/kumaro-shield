<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Journal;

/**
 * Journal lifecycle statuses (M4.4 foundation).
 *
 * Deliberately narrower than execution results: only outcomes
 * that passed every pre-mutation safety gate may enter the
 * journal, so refused plans (not_required, blocked, stale,
 * unsupported, indeterminate) are unrepresentable here.
 * STARTED marks durable intent before mutation; every other
 * value is a completed outcome. Impossible combinations (for
 * example STARTED with a rollback result) are rejected by the
 * entry factories, not merely documented.
 */
final class HardeningJournalStatus
{
    public const STARTED        = 'started';
    public const APPLIED        = 'applied';
    public const FAILED         = 'failed';
    public const ROLLED_BACK    = 'rolled_back';
    public const ROLLBACK_FAILED = 'rollback_failed';

    /**
     * @var array<string,int> Status value to deterministic rank.
     */
    private const RANKS = [
        self::STARTED         => 0,
        self::APPLIED         => 1,
        self::FAILED          => 2,
        self::ROLLED_BACK     => 3,
        self::ROLLBACK_FAILED => 4,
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

    public static function started(): self
    {
        return new self(self::STARTED, self::RANKS[self::STARTED]);
    }

    public static function applied(): self
    {
        return new self(self::APPLIED, self::RANKS[self::APPLIED]);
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
            self::STARTED,
            self::APPLIED,
            self::FAILED,
            self::ROLLED_BACK,
            self::ROLLBACK_FAILED,
        ];
    }

    /**
     * @throws \InvalidArgumentException When the value is not a known journal status.
     */
    public static function from_string(string $value): self
    {
        if (!isset(self::RANKS[$value])) {
            throw new \InvalidArgumentException(
                sprintf('Invalid journal status "%s". Use started, applied, failed, rolled_back or rollback_failed.', $value) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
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

    public function is_started(): bool
    {
        return $this->value === self::STARTED;
    }

    public function equals(HardeningJournalStatus $other): bool
    {
        return $this->value === $other->value;
    }
}
