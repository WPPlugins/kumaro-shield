<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Bounded normalized HTTP method token (M6.2).
 *
 * Known methods keep their literal; any other syntactically valid
 * token collapses to OTHER so future rules switch on a closed set.
 * Unknown method != malicious: OTHER is a neutral classification.
 * Malformed input (non-string, empty, overlong, control characters,
 * spaces, lowercase/mixed case) becomes INVALID — a bounded structural
 * state, never a fatal and never a verdict.
 */
final class RequestMethod
{
    public const OTHER   = 'OTHER';
    public const INVALID = 'INVALID';

    /**
     * @var array<int,string>
     */
    private const KNOWN = [
        'GET',
        'POST',
        'PUT',
        'PATCH',
        'DELETE',
        'HEAD',
        'OPTIONS',
    ];

    /**
     * @var string
     */
    private $value;

    /**
     * @var bool
     */
    private $known;

    /**
     * @var bool
     */
    private $valid;

    private function __construct(string $value, bool $known, bool $valid)
    {
        $this->value = $value;
        $this->known = $known;
        $this->valid = $valid;
    }

    /**
     * @param mixed $raw Untrusted method as seen by the server layer.
     */
    public static function from_raw($raw): self
    {
        if (!is_string($raw) || $raw === '' || strlen($raw) > FirewallBounds::MAX_METHOD_LENGTH) {
            return new self(self::INVALID, false, false);
        }

        if (preg_match('/^[A-Z]+$/', $raw) !== 1) {
            return new self(self::INVALID, false, false);
        }

        if (in_array($raw, self::KNOWN, true)) {
            return new self($raw, true, true);
        }

        return new self(self::OTHER, false, true);
    }

    public function value(): string
    {
        return $this->value;
    }

    public function is_known(): bool
    {
        return $this->known;
    }

    public function is_valid(): bool
    {
        return $this->valid;
    }
}
