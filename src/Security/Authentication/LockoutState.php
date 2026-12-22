<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

/**
 * Immutable lockout record for one network identity (M3.2 state).
 *
 * Minimal by design: denial expiry (UTC timestamp), escalation
 * level, and the last lockout creation instant (drives tiering and
 * quiet-period decay). No usernames, no addresses, no history —
 * the key already identifies the source.
 */
final class LockoutState
{
    /**
     * @var int UTC timestamp until which authentication is denied.
     */
    private $locked_until;

    /**
     * @var int Escalation tier that produced this lockout.
     */
    private $level;

    /**
     * @var int UTC timestamp of this lockout's creation.
     */
    private $last_lockout_at;

    /**
     * @throws \InvalidArgumentException On non-sane values.
     */
    public function __construct(int $locked_until, int $level, int $last_lockout_at)
    {
        if ($locked_until < 1 || $level < 0 || $last_lockout_at < 1) {
            throw new \InvalidArgumentException('Lockout state requires a positive expiry, a non-negative level and a positive creation time.');
        }

        $this->locked_until    = $locked_until;
        $this->level           = $level;
        $this->last_lockout_at = $last_lockout_at;
    }

    public function locked_until(): int
    {
        return $this->locked_until;
    }

    public function level(): int
    {
        return $this->level;
    }

    public function last_lockout_at(): int
    {
        return $this->last_lockout_at;
    }
}
