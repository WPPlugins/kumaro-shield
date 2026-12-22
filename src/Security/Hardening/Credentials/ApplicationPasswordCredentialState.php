<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Credentials;

use Kumaro\Shield\Support\Identifier;

/**
 * Application Password credential existence classification
 * (M4.12 second automatic control).
 *
 * Security-relevant eligibility state — never advisory text.
 * Exactly one of three bounded classifications, with bounded
 * count metadata only when presence is positively known:
 *
 * - ZERO_KNOWN: an exhaustive bounded scan proved no
 *   credentials exist, so the normal explicit Apply flow may
 *   proceed.
 * - ONE_OR_MORE: at least one credential is known to exist, so
 *   a stronger explicit confirmation is required before any
 *   mutation.
 * - UNKNOWN: existence could not be established (unreadable
 *   state, or more users than the scan bound), which must never
 *   be treated as zero: only a blocked/manual path may proceed.
 *
 * Carries no credential material of any kind: no names, no
 * hashes, no UUIDs, no secrets, no tokens, no IPs — only two
 * small integer counts plus a truncation flag. Counts are
 * shown only when the scan completed without truncation.
 */
final class ApplicationPasswordCredentialState
{
    public const ZERO_KNOWN = 'zero_known';
    public const ONE_OR_MORE = 'one_or_more';
    public const UNKNOWN     = 'unknown';

    /**
     * @var string
     */
    private $classification;

    /**
     * @var int Known credential total; zero unless ONE_OR_MORE.
     */
    private $credential_count;

    /**
     * @var int Known user total holding credentials; zero unless ONE_OR_MORE.
     */
    private $user_count;

    /**
     * @var bool Whether the scan stopped at its user bound, so counts are partial lower bounds.
     */
    private $truncated;

    private function __construct(string $classification, int $credential_count, int $user_count, bool $truncated)
    {
        $this->classification   = $classification;
        $this->credential_count = $credential_count;
        $this->user_count       = $user_count;
        $this->truncated        = $truncated;
    }

    public static function zero(): self
    {
        return new self(self::ZERO_KNOWN, 0, 0, false);
    }

    public static function unknown(): self
    {
        return new self(self::UNKNOWN, 0, 0, false);
    }

    /**
     * @throws \InvalidArgumentException When counts are not non-negative integers.
     */
    public static function one_or_more(int $credential_count, int $user_count, bool $truncated = false): self
    {
        if ($credential_count < 1 || $user_count < 1) {
            throw new \InvalidArgumentException(
                'Known credential presence requires at least one credential for at least one user.'
            );
        }

        return new self(self::ONE_OR_MORE, $credential_count, $user_count, $truncated);
    }

    /**
     * @param mixed $classification Untrusted classification string.
     *
     * @throws \InvalidArgumentException When the classification is not one of the three known values.
     */
    public static function from_classification($classification): self
    {
        if ($classification === self::ZERO_KNOWN) {
            return self::zero();
        }

        if ($classification === self::ONE_OR_MORE) {
            throw new \InvalidArgumentException(
                'Presence without bounded counts cannot be rebuilt from a classification alone.'
            );
        }

        if ($classification === self::UNKNOWN) {
            return self::unknown();
        }

        throw new \InvalidArgumentException(
            'Unknown Application Password credential classification.'
        );
    }

    /**
     * @throws \InvalidArgumentException When any field is malformed.
     */
    public static function create(string $classification, int $credential_count, int $user_count, bool $truncated): self
    {
        Identifier::assert_valid($classification, 'credential classification');

        if ($classification !== self::ZERO_KNOWN
            && $classification !== self::ONE_OR_MORE
            && $classification !== self::UNKNOWN
        ) {
            throw new \InvalidArgumentException(
                'Unknown Application Password credential classification.'
            );
        }

        if ($credential_count < 0 || $user_count < 0) {
            throw new \InvalidArgumentException(
                'Credential counts must be non-negative.'
            );
        }

        if ($classification !== self::ONE_OR_MORE) {
            return new self($classification, 0, 0, false);
        }

        return self::one_or_more($credential_count, $user_count, $truncated);
    }

    public function classification(): string
    {
        return $this->classification;
    }

    public function credential_count(): int
    {
        return $this->credential_count;
    }

    public function user_count(): int
    {
        return $this->user_count;
    }

    public function is_truncated(): bool
    {
        return $this->truncated;
    }

    public function is_zero_known(): bool
    {
        return $this->classification === self::ZERO_KNOWN;
    }

    public function is_known_present(): bool
    {
        return $this->classification === self::ONE_OR_MORE;
    }

    public function is_unknown(): bool
    {
        return $this->classification === self::UNKNOWN;
    }

    /**
     * Whether counts may be shown to an administrator: only
     * positively known, complete counts — never partial lower
     * bounds presented as exact totals.
     */
    public function counts_are_displayable(): bool
    {
        return $this->classification === self::ONE_OR_MORE && !$this->truncated;
    }
}
