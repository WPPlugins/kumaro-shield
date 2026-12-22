<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Request scheme resolved from server-known state (M6.2).
 *
 * Only http/https are recognized. The value is derived from the
 * server's own TLS knowledge (e.g. HTTPS flag), never from a
 * client-controlled forwarded-proto header: forwarded protocol
 * claims are untrusted unless the M3.3 proxy architecture explicitly
 * authorizes them, which M6.2 does not consume.
 */
final class RequestScheme
{
    public const HTTP    = 'http';
    public const HTTPS   = 'https';
    public const UNKNOWN = 'unknown';

    /**
     * @var string
     */
    private $value;

    private function __construct(string $value)
    {
        $this->value = $value;
    }

    public static function from_https_flag(bool $is_https): self
    {
        return new self($is_https ? self::HTTPS : self::HTTP);
    }

    /**
     * @param mixed $raw Untrusted scheme-shaped input (tests/ports only).
     */
    public static function from_raw($raw): self
    {
        if (!is_string($raw)) {
            return new self(self::UNKNOWN);
        }

        $candidate = strtolower(trim($raw));

        if ($candidate === self::HTTP || $candidate === self::HTTPS) {
            return new self($candidate);
        }

        return new self(self::UNKNOWN);
    }

    public function value(): string
    {
        return $this->value;
    }

    public function is_known(): bool
    {
        return $this->value === self::HTTP || $this->value === self::HTTPS;
    }
}
