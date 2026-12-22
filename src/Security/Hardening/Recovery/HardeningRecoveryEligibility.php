<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Recovery;

/**
 * Future recovery eligibility (M4.5 reasoning foundation).
 *
 * Deliberately separate from classification: a LIKELY verdict
 * never implies that any executable recovery exists. The
 * default for every control is NOT_ELIGIBLE; a control leaves
 * that posture only through an explicit, reviewed policy entry.
 *
 * - not_eligible: no future recovery may be considered.
 * - manual_review_only: a human may review; nothing automatic.
 * - potentially_recoverable: a future executor could be
 *   considered (no production control holds this in M4.5).
 */
final class HardeningRecoveryEligibility
{
    public const NOT_ELIGIBLE           = 'not_eligible';
    public const MANUAL_REVIEW_ONLY     = 'manual_review_only';
    public const POTENTIALLY_RECOVERABLE = 'potentially_recoverable';

    /**
     * @var array<string,int> Value to deterministic rank.
     */
    private const RANKS = [
        self::NOT_ELIGIBLE            => 0,
        self::MANUAL_REVIEW_ONLY      => 1,
        self::POTENTIALLY_RECOVERABLE => 2,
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

    public static function not_eligible(): self
    {
        return new self(self::NOT_ELIGIBLE, self::RANKS[self::NOT_ELIGIBLE]);
    }

    public static function manual_review_only(): self
    {
        return new self(self::MANUAL_REVIEW_ONLY, self::RANKS[self::MANUAL_REVIEW_ONLY]);
    }

    public static function potentially_recoverable(): self
    {
        return new self(self::POTENTIALLY_RECOVERABLE, self::RANKS[self::POTENTIALLY_RECOVERABLE]);
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::NOT_ELIGIBLE,
            self::MANUAL_REVIEW_ONLY,
            self::POTENTIALLY_RECOVERABLE,
        ];
    }

    /**
     * @throws \InvalidArgumentException When the value is not a known eligibility.
     */
    public static function from_string(string $value): self
    {
        if (!isset(self::RANKS[$value])) {
            throw new \InvalidArgumentException(
                sprintf('Invalid recovery eligibility "%s".', $value) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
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

    public function is_not_eligible(): bool
    {
        return $this->value === self::NOT_ELIGIBLE;
    }

    public function equals(HardeningRecoveryEligibility $other): bool
    {
        return $this->value === $other->value;
    }
}
