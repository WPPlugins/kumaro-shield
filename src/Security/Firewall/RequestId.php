<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Opaque per-request correlation identifier (M6.2).
 *
 * Random, single-request scope. Carries no IP, user id, path, or
 * timestamp semantics, so it is safe to log and to join a request's
 * own observations. Validated on construction/hydration: bounded
 * length, strict unreserved charset. Generation uses random_bytes();
 * tests inject fixed identifiers for determinism.
 */
final class RequestId
{
    /**
     * @var string
     */
    private $value;

    private function __construct(string $value)
    {
        $this->value = $value;
    }

    /**
     * Generate a fresh unpredictable identifier (16 random bytes, hex).
     *
     * @throws \RuntimeException When no randomness is available.
     */
    public static function generate(): self
    {
        try {
            $bytes = random_bytes(16);
        } catch (\Exception $exception) {
            throw new \RuntimeException('Could not generate a request identifier.');
        }

        return new self(bin2hex($bytes));
    }

    /**
     * Hydrate from a stored or injected identifier.
     *
     * @throws \InvalidArgumentException When the value is malformed.
     */
    public static function from_string(string $value): self
    {
        if ($value === '' || strlen($value) > FirewallBounds::MAX_REQUEST_ID_LENGTH) {
            throw new \InvalidArgumentException('Request identifier has an invalid length.');
        }

        if (preg_match('/^[A-Za-z0-9_-]+$/', $value) !== 1) {
            throw new \InvalidArgumentException('Request identifier uses an invalid charset.');
        }

        return new self($value);
    }

    public function value(): string
    {
        return $this->value;
    }

    public function equals(RequestId $other): bool
    {
        return $this->value === $other->value;
    }
}
