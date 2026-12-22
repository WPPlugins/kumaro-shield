<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Journal;

/**
 * Post-mutation verification outcomes (M4.4 foundation).
 *
 * Recorded explicitly, never inferred: a successful write call
 * alone leaves verification NOT_RUN, and only a fresh
 * compliant reinspection earns COMPLIANT.
 */
final class HardeningJournalVerification
{
    public const NOT_RUN       = 'not_run';
    public const COMPLIANT     = 'compliant';
    public const NON_COMPLIANT = 'non_compliant';
    public const INDETERMINATE = 'indeterminate';
    public const UNSUPPORTED   = 'unsupported';

    /**
     * @var array<string,int> Value to deterministic rank.
     */
    private const RANKS = [
        self::NOT_RUN       => 0,
        self::COMPLIANT     => 1,
        self::NON_COMPLIANT => 2,
        self::INDETERMINATE => 3,
        self::UNSUPPORTED   => 4,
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

    public static function not_run(): self
    {
        return new self(self::NOT_RUN, self::RANKS[self::NOT_RUN]);
    }

    public static function compliant(): self
    {
        return new self(self::COMPLIANT, self::RANKS[self::COMPLIANT]);
    }

    public static function non_compliant(): self
    {
        return new self(self::NON_COMPLIANT, self::RANKS[self::NON_COMPLIANT]);
    }

    public static function indeterminate(): self
    {
        return new self(self::INDETERMINATE, self::RANKS[self::INDETERMINATE]);
    }

    public static function unsupported(): self
    {
        return new self(self::UNSUPPORTED, self::RANKS[self::UNSUPPORTED]);
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::NOT_RUN,
            self::COMPLIANT,
            self::NON_COMPLIANT,
            self::INDETERMINATE,
            self::UNSUPPORTED,
        ];
    }

    /**
     * @throws \InvalidArgumentException When the value is not a known verification outcome.
     */
    public static function from_string(string $value): self
    {
        if (!isset(self::RANKS[$value])) {
            throw new \InvalidArgumentException(
                sprintf('Invalid journal verification "%s".', $value) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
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

    public function equals(HardeningJournalVerification $other): bool
    {
        return $this->value === $other->value;
    }
}
