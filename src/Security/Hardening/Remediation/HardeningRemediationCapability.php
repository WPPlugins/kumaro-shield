<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

/**
 * Remediation capability for one hardening control (M4.2 planning).
 *
 * - supported: the non-compliant assessment has a known bounded
 *   remediation strategy (manual strategies count as supported —
 *   the change is understood even though Kumaro Shield will not
 *   automate it here).
 * - unsupported: no sufficiently safe remediation strategy can
 *   currently be defined.
 * - not_required: the control already meets policy.
 * - blocked: a strategy exists but a required precondition is not
 *   met, so safe planning cannot complete.
 *
 * Capability never hides errors: planner failures surface as
 * indeterminate plans, never as a capability value.
 */
final class HardeningRemediationCapability
{
    public const SUPPORTED     = 'supported';
    public const UNSUPPORTED   = 'unsupported';
    public const NOT_REQUIRED  = 'not_required';
    public const BLOCKED       = 'blocked';

    /**
     * @var array<string,int> Capability value to deterministic rank.
     */
    private const RANKS = [
        self::SUPPORTED    => 0,
        self::UNSUPPORTED  => 1,
        self::NOT_REQUIRED => 2,
        self::BLOCKED      => 3,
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

    public static function supported(): self
    {
        return new self(self::SUPPORTED, self::RANKS[self::SUPPORTED]);
    }

    public static function unsupported(): self
    {
        return new self(self::UNSUPPORTED, self::RANKS[self::UNSUPPORTED]);
    }

    public static function not_required(): self
    {
        return new self(self::NOT_REQUIRED, self::RANKS[self::NOT_REQUIRED]);
    }

    public static function blocked(): self
    {
        return new self(self::BLOCKED, self::RANKS[self::BLOCKED]);
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::SUPPORTED,
            self::UNSUPPORTED,
            self::NOT_REQUIRED,
            self::BLOCKED,
        ];
    }

    /**
     * @throws \InvalidArgumentException When the value is not a known capability.
     */
    public static function from_string(string $value): self
    {
        if (!isset(self::RANKS[$value])) {
            throw new \InvalidArgumentException(
                sprintf('Invalid remediation capability "%s". Use supported, unsupported, not_required or blocked.', $value) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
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

    public function equals(HardeningRemediationCapability $other): bool
    {
        return $this->value === $other->value;
    }
}
