<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

/**
 * Immutable authentication-enforcement decision (M3.2 verdict).
 *
 * Either ALLOW (authentication proceeds untouched) or
 * TEMPORARILY_DENY (WordPress must receive a generic denial error).
 * Denials carry only safe machine information — reason code, UTC
 * expiry and whole retry-after seconds — never secrets, user input,
 * counts, or addresses beyond what the caller already holds.
 */
final class AuthenticationDecision
{
    public const ALLOW           = 'allow';
    public const TEMPORARILY_DENY = 'temporarily_deny';

    /**
     * @var string One of ALLOW/TEMPORARILY_DENY.
     */
    private $outcome;

    /**
     * @var string Stable machine reason (e.g. 'no_lockout').
     */
    private $reason;

    /**
     * @var \DateTimeImmutable|null Denial expiry, always UTC.
     */
    private $locked_until;

    /**
     * @var int Whole seconds until retry (0 when allowed).
     */
    private $retry_after_seconds;

    private function __construct(
        string $outcome,
        string $reason,
        ?\DateTimeImmutable $locked_until,
        int $retry_after_seconds
    ) {
        $this->outcome             = $outcome;
        $this->reason              = $reason;
        $this->locked_until        = $locked_until;
        $this->retry_after_seconds = $retry_after_seconds;
    }

    public static function allow(string $reason = 'no_lockout'): self
    {
        return new self(self::ALLOW, $reason, null, 0);
    }

    public static function temporarily_deny(
        \DateTimeImmutable $locked_until,
        \DateTimeImmutable $now,
        string $reason = 'source_locked'
    ): self {
        $locked_until = $locked_until->setTimezone(new \DateTimeZone('UTC'));
        $retry        = $locked_until->getTimestamp() - $now->getTimestamp();

        return new self(self::TEMPORARILY_DENY, $reason, $locked_until, $retry > 0 ? $retry : 0);
    }

    public function is_allowed(): bool
    {
        return $this->outcome === self::ALLOW;
    }

    public function is_denied(): bool
    {
        return $this->outcome === self::TEMPORARILY_DENY;
    }

    public function outcome(): string
    {
        return $this->outcome;
    }

    public function reason(): string
    {
        return $this->reason;
    }

    public function locked_until(): ?\DateTimeImmutable
    {
        return $this->locked_until;
    }

    public function retry_after_seconds(): int
    {
        return $this->retry_after_seconds;
    }
}
