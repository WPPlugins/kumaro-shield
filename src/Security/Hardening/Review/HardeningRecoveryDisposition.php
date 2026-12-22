<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Review;

/**
 * Bounded administrative disposition (M4.6 governance).
 *
 * The only verdicts an administrator may record over an
 * unresolved hardening attempt. Each value is governance
 * metadata only: none authorizes mutation, rollback,
 * restoration, replay, or remediation, and none alters
 * recovery eligibility. Action-implying verdicts such as
 * rollback, restore, retry, reapply, execute, or recover
 * are unrepresentable here by design.
 *
 * - no_action_required: reviewed evidence needs nothing now.
 * - manual_remediation_required: human handling outside any
 *   automatic path is needed; carries no instructions.
 * - acknowledged: the unresolved attempt is accepted as not
 *   automatically determinable or recoverable.
 * - superseded: the attempt is no longer the operative
 *   concern; later state or history supersedes it.
 */
final class HardeningRecoveryDisposition
{
    public const NO_ACTION_REQUIRED          = 'no_action_required';
    public const MANUAL_REMEDIATION_REQUIRED = 'manual_remediation_required';
    public const ACKNOWLEDGED                = 'acknowledged';
    public const SUPERSEDED                  = 'superseded';

    /**
     * @var array<string,int> Value to deterministic rank.
     */
    private const RANKS = [
        self::NO_ACTION_REQUIRED         => 0,
        self::MANUAL_REMEDIATION_REQUIRED => 1,
        self::ACKNOWLEDGED               => 2,
        self::SUPERSEDED                 => 3,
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

    public static function no_action_required(): self
    {
        return new self(self::NO_ACTION_REQUIRED, self::RANKS[self::NO_ACTION_REQUIRED]);
    }

    public static function manual_remediation_required(): self
    {
        return new self(self::MANUAL_REMEDIATION_REQUIRED, self::RANKS[self::MANUAL_REMEDIATION_REQUIRED]);
    }

    public static function acknowledged(): self
    {
        return new self(self::ACKNOWLEDGED, self::RANKS[self::ACKNOWLEDGED]);
    }

    public static function superseded(): self
    {
        return new self(self::SUPERSEDED, self::RANKS[self::SUPERSEDED]);
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::NO_ACTION_REQUIRED,
            self::MANUAL_REMEDIATION_REQUIRED,
            self::ACKNOWLEDGED,
            self::SUPERSEDED,
        ];
    }

    /**
     * @throws \InvalidArgumentException When the value is not a known disposition.
     */
    public static function from_string(string $value): self
    {
        if (!isset(self::RANKS[$value])) {
            throw new \InvalidArgumentException(
                sprintf('Invalid recovery disposition "%s".', $value) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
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

    public function equals(HardeningRecoveryDisposition $other): bool
    {
        return $this->value === $other->value;
    }
}
