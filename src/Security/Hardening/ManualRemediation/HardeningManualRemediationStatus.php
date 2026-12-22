<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\ManualRemediation;

/**
 * Bounded manual-remediation case status (M4.7 tracking).
 *
 * Operational workflow metadata only: a status never
 * authorizes mutation, never permits rollback, never grants
 * recovery eligibility, and never changes what the live
 * hardening assessment reports. In particular,
 * verified_resolved is a current-state observation — not a
 * certificate about who changed what, when, or whether the
 * old M4.4 execution succeeded.
 *
 * - open: manual remediation is required and not yet marked
 *   as actively being worked.
 * - in_progress: an administrator indicates outside work is
 *   underway. Kumaro Shield itself changes nothing.
 * - verified_resolved: a fresh live M4.1 inspection proves
 *   the control is currently compliant under the unchanged
 *   desired policy.
 * - closed_no_change: governance closure without claiming
 *   compliance. The control may still assess non-compliant.
 */
final class HardeningManualRemediationStatus
{
    public const OPEN               = 'open';
    public const IN_PROGRESS        = 'in_progress';
    public const VERIFIED_RESOLVED  = 'verified_resolved';
    public const CLOSED_NO_CHANGE   = 'closed_no_change';

    /**
     * @var array<string,int> Value to deterministic rank.
     */
    private const RANKS = [
        self::OPEN              => 0,
        self::IN_PROGRESS       => 1,
        self::VERIFIED_RESOLVED => 2,
        self::CLOSED_NO_CHANGE  => 3,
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

    public static function open(): self
    {
        return new self(self::OPEN, self::RANKS[self::OPEN]);
    }

    public static function in_progress(): self
    {
        return new self(self::IN_PROGRESS, self::RANKS[self::IN_PROGRESS]);
    }

    public static function verified_resolved(): self
    {
        return new self(self::VERIFIED_RESOLVED, self::RANKS[self::VERIFIED_RESOLVED]);
    }

    public static function closed_no_change(): self
    {
        return new self(self::CLOSED_NO_CHANGE, self::RANKS[self::CLOSED_NO_CHANGE]);
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::OPEN,
            self::IN_PROGRESS,
            self::VERIFIED_RESOLVED,
            self::CLOSED_NO_CHANGE,
        ];
    }

    /**
     * @throws \InvalidArgumentException When the value is not a known status.
     */
    public static function from_string(string $value): self
    {
        if (!isset(self::RANKS[$value])) {
            throw new \InvalidArgumentException(
                sprintf('Invalid manual remediation status "%s".', $value) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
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

    public function equals(HardeningManualRemediationStatus $other): bool
    {
        return $this->value === $other->value;
    }

    public function is_terminal(): bool
    {
        return $this->value === self::VERIFIED_RESOLVED
            || $this->value === self::CLOSED_NO_CHANGE;
    }
}
