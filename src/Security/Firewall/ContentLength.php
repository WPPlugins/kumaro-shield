<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Safely parsed Content-Length view (M6.2).
 *
 * Negative, non-numeric, empty-padded, or overflowing values become
 * an invalid/unknown structural state — never an integer, and
 * never a number anyone may allocate from. Allocation decisions
 * use the fixed inspection budgets, not client claims.
 */
final class ContentLength
{
    public const VALID   = 'valid';
    public const INVALID = 'invalid';
    public const UNKNOWN = 'unknown';

    /**
     * @var int|null
     */
    private $value;

    /**
     * @var string
     */
    private $status;

    private function __construct(?int $value, string $status)
    {
        $this->value  = $value;
        $this->status = $status;
    }

    public static function unknown(): self
    {
        return new self(null, self::UNKNOWN);
    }

    /**
     * @param mixed $raw Untrusted Content-Length header value.
     */
    public static function from_raw($raw): self
    {
        if ($raw === null || $raw === '') {
            return self::unknown();
        }

        if (is_int($raw)) {
            return $raw >= 0 ? new self($raw, self::VALID) : new self(null, self::INVALID);
        }

        if (!is_string($raw)) {
            return new self(null, self::INVALID);
        }

        $candidate = trim($raw);

        if ($candidate === '' || strlen($candidate) > FirewallBounds::MAX_CONTENT_LENGTH_DIGITS) {
            return new self(null, self::INVALID);
        }

        if (preg_match('/^[0-9]+$/', $candidate) !== 1) {
            return new self(null, self::INVALID);
        }

        $stripped = ltrim($candidate, '0');
        $stripped = $stripped === '' ? '0' : $stripped;

        // Anything that cannot fit comfortably in a PHP int without
        // overflow games is invalid without conversion.
        if (strlen($stripped) > 15) {
            return new self(null, self::INVALID);
        }

        return new self((int) $stripped, self::VALID);
    }

    public function value(): ?int
    {
        return $this->value;
    }

    public function status(): string
    {
        return $this->status;
    }

    public function is_valid(): bool
    {
        return $this->status === self::VALID;
    }
}
