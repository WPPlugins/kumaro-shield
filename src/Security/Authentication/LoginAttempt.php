<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

/**
 * Immutable authentication-attempt representation (M3.1 domain).
 *
 * Carries only what detection and evidence need: when it happened
 * (UTC), the normalized network identity, the attempted username
 * (trimmed, bounded, UTF-8-safe — never enriched with profile data),
 * and the outcome. There is deliberately NO password/credential
 * field anywhere on this object — a password cannot be passed,
 * stored, or leaked because no parameter for it exists.
 */
final class LoginAttempt
{
    public const FAILED    = 'failed';
    public const SUCCEEDED = 'succeeded';

    /**
     * Maximum username length kept for state/context evidence.
     * WordPress logins cap at 60 characters; 4x headroom bounds
     * attacker-controlled input without harming legitimate names.
     */
    public const MAX_USERNAME_LENGTH = 255;

    /**
     * @var \DateTimeImmutable Occurrence instant, always UTC.
     */
    private $occurred_at;

    /**
     * @var string Validated IP or ClientAddress::UNKNOWN.
     */
    private $network_identity;

    /**
     * @var string Normalized attempted username (never enriched).
     */
    private $username;

    /**
     * @var string One of FAILED/SUCCEEDED.
     */
    private $outcome;

    /**
     * @throws \InvalidArgumentException On unknown outcome.
     */
    public function __construct(
        \DateTimeImmutable $occurred_at,
        string $network_identity,
        string $username,
        string $outcome = self::FAILED
    ) {
        if ($outcome !== self::FAILED && $outcome !== self::SUCCEEDED) {
            throw new \InvalidArgumentException('Login attempt outcome must be failed or succeeded.');
        }

        $this->occurred_at      = $occurred_at->setTimezone(new \DateTimeZone('UTC'));
        $this->network_identity = $network_identity;
        $this->username         = self::normalize_username($username);
        $this->outcome          = $outcome;
    }

    public function occurred_at(): \DateTimeImmutable
    {
        return $this->occurred_at;
    }

    public function network_identity(): string
    {
        return $this->network_identity;
    }

    public function username(): string
    {
        return $this->username;
    }

    public function outcome(): string
    {
        return $this->outcome;
    }

    public function is_failure(): bool
    {
        return $this->outcome === self::FAILED;
    }

    /**
     * Trim surrounding whitespace and bound length without breaking
     * multibyte sequences (byte cut, then rewind to valid UTF-8).
     */
    private static function normalize_username(string $username): string
    {
        // Attempted usernames are attacker-controlled evidence:
        // strip control bytes so stored context can never carry
        // log/terminal control sequences (output escaping remains
        // the display boundary; this keeps the stored value clean).
        $cleaned = preg_replace('/[\x00-\x1F\x7F]/', '', $username);
        $username = trim(is_string($cleaned) ? $cleaned : '');

        if (strlen($username) <= self::MAX_USERNAME_LENGTH) {
            return $username;
        }

        $cut = substr($username, 0, self::MAX_USERNAME_LENGTH);

        while ($cut !== '' && preg_match('//u', $cut) !== 1) {
            $cut = substr($cut, 0, -1);
        }

        return $cut;
    }
}
