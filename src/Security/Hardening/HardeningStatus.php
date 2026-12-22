<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening;

/**
 * Deterministic hardening-assessment status (M4.1 detection foundation).
 *
 * - compliant: current state satisfies policy.
 * - non_compliant: current state is known and violates policy.
 * - unsupported: the control cannot apply in this environment.
 * - indeterminate: the current state cannot be safely established.
 *
 * Read failures map to indeterminate, never to compliant or
 * non_compliant. Unsupported is reserved for controls that genuinely
 * do not apply — never a generic error bucket.
 */
final class HardeningStatus
{
    public const COMPLIANT     = 'compliant';
    public const NON_COMPLIANT = 'non_compliant';
    public const UNSUPPORTED   = 'unsupported';
    public const INDETERMINATE = 'indeterminate';

    /**
     * @var array<string,int> Status value to deterministic rank.
     */
    private const RANKS = [
        self::COMPLIANT     => 0,
        self::NON_COMPLIANT => 1,
        self::UNSUPPORTED   => 2,
        self::INDETERMINATE => 3,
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

    public static function compliant(): self
    {
        return new self(self::COMPLIANT, self::RANKS[self::COMPLIANT]);
    }

    public static function non_compliant(): self
    {
        return new self(self::NON_COMPLIANT, self::RANKS[self::NON_COMPLIANT]);
    }

    public static function unsupported(): self
    {
        return new self(self::UNSUPPORTED, self::RANKS[self::UNSUPPORTED]);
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
            self::COMPLIANT,
            self::NON_COMPLIANT,
            self::UNSUPPORTED,
            self::INDETERMINATE,
        ];
    }

    /**
     * @throws \InvalidArgumentException When the value is not a known status.
     */
    public static function from_string(string $value): self
    {
        if (!isset(self::RANKS[$value])) {
            throw new \InvalidArgumentException(
                sprintf('Invalid hardening status "%s". Use compliant, non_compliant, unsupported or indeterminate.', $value) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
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

    public function is_compliant(): bool
    {
        return $this->value === self::COMPLIANT;
    }

    public function equals(HardeningStatus $other): bool
    {
        return $this->value === $other->value;
    }
}
