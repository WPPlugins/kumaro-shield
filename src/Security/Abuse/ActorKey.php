<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Pseudonymous behavioral actor key (M7.2).
 *
 * Immutable, bounded, validated at construction: exactly 32
 * lowercase hex characters (128 bits of HMAC-SHA256 output).
 * Arbitrary raw strings cannot masquerade as keys — hydration
 * rejects anything outside the format, so attacker-controlled
 * input can never become a state key.
 *
 * The key carries no IP, user, device, session, or timestamp
 * semantics by itself; it is an opaque aggregation handle
 * whose meaning lives only in the derivation contract
 * (ActorKeyFactory) and the bounded state it addresses.
 */
final class ActorKey
{
    /**
     * Actor-key format version. Derivation changes must bump
     * this and must never silently reinterpret version-1 state.
     */
    public const VERSION = 1;

    public const KEY_LENGTH = 32;

    /**
     * @var string
     */
    private $value;

    /**
     * @var int
     */
    private $version;

    private function __construct(string $value, int $version)
    {
        $this->value   = $value;
        $this->version = $version;
    }

    /**
     * Hydrate from a stored or derived key.
     *
     * @throws \InvalidArgumentException When the format or version is wrong.
     */
    public static function from_string(string $value, int $version = self::VERSION): self
    {
        if ($version !== self::VERSION) {
            throw new \InvalidArgumentException('Actor key version is not supported.');
        }

        if (strlen($value) !== self::KEY_LENGTH) {
            throw new \InvalidArgumentException('Actor key has an invalid length.');
        }

        if (preg_match('/^[0-9a-f]{32}$/', $value) !== 1) {
            throw new \InvalidArgumentException('Actor key uses an invalid charset.');
        }

        return new self($value, $version);
    }

    public function value(): string
    {
        return $this->value;
    }

    public function version(): int
    {
        return $this->version;
    }

    public function equals(ActorKey $other): bool
    {
        return $this->value === $other->value && $this->version === $other->version;
    }

    /**
     * Bounded safe metadata: version and length only. The key
     * value itself travels only where a state address is
     * required (store calls, snapshots), never in logs.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'version'    => $this->version,
            'key_length' => self::KEY_LENGTH,
        ];
    }
}
