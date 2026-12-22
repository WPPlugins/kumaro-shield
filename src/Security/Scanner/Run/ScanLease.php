<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

/**
 * Expiring worker lease (M5.3 foundation).
 *
 * A lease prevents two workers from progressing the same scan at
 * once, and expiry bounds crash recovery: a vanished worker stops
 * blocking after the TTL. A lease is coordination, never trust —
 * every publish still passes version CAS plus token/generation
 * checks, so a stale worker cannot overwrite newer state.
 */
final class ScanLease
{
    /**
     * @var string
     */
    private $token;

    /**
     * @var int
     */
    private $generation;

    /**
     * @var int
     */
    private $acquired_at;

    /**
     * @var int
     */
    private $expires_at;

    private function __construct(string $token, int $generation, int $acquired_at, int $expires_at)
    {
        $this->token       = $token;
        $this->generation  = $generation;
        $this->acquired_at = $acquired_at;
        $this->expires_at  = $expires_at;
    }

    /**
     * @throws ScanRunException On malformed lease terms.
     */
    public static function acquire(string $token, int $generation, int $now, int $ttl_seconds): self
    {
        ScanId::assert_valid($token);

        if ($generation < 1 || $now < 0 || $ttl_seconds < 1) {
            throw new ScanRunException('Malformed scan lease terms.');
        }

        return new self($token, $generation, $now, $now + $ttl_seconds);
    }

    public function is_live(int $now): bool
    {
        return $now < $this->expires_at;
    }

    public function matches(string $token, int $generation): bool
    {
        return $token === $this->token && $generation === $this->generation;
    }

    public function token(): string
    {
        return $this->token;
    }

    public function generation(): int
    {
        return $this->generation;
    }

    public function acquired_at(): int
    {
        return $this->acquired_at;
    }

    public function expires_at(): int
    {
        return $this->expires_at;
    }
}
