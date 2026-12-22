<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Behavioral actor identity (M7.2).
 *
 * Immutable value object distinguishing exactly two cases:
 * a known network actor (M3-canonical IP address) and the
 * explicit unknown actor. Unknown identity is a first-class
 * case — never a fake IP such as 0.0.0.0, never the string
 * "anonymous" used as an address — so unrelated traffic can
 * never be aggregated under one shared key by accident.
 *
 * The canonical address is held privately for actor-key
 * derivation inside this package. It is deliberately
 * excluded from describe()/serialization: presence of an
 * accessor does not imply permission to persist or emit.
 *
 * ACTOR_KEY != HUMAN_IDENTITY and != DEVICE_IDENTITY: this
 * is a privacy-preserving network-behavior aggregation key.
 * NAT gateways, shared egress, and VPN exits combine many
 * legitimate users behind one address, and this model
 * cannot tell them apart. That is expected behavior.
 */
final class ActorIdentity
{
    public const KNOWN_NETWORK_ACTOR = 'known_network_actor';
    public const UNKNOWN_ACTOR       = 'unknown_actor';

    /**
     * @var string
     */
    private $kind;

    /**
     * @var string|null Canonical M3 address when known, null when unknown.
     */
    private $canonical_network_address;

    private function __construct(string $kind, ?string $canonical_network_address)
    {
        $this->kind                      = $kind;
        $this->canonical_network_address = $canonical_network_address;
    }

    /**
     * Build from an already-resolved M3 client address string.
     *
     * The caller passes ClientAddress::resolve() output directly:
     * M7 never reparses X-Forwarded-For, never trusts another
     * header, and never reimplements CIDR logic. The M3 UNKNOWN
     * sentinel (and any non-address input) becomes the explicit
     * unknown actor rather than failing or fabricating an IP.
     *
     * @param mixed $resolved ClientAddress::resolve() output.
     */
    public static function from_resolved_client_address($resolved): self
    {
        if (!is_string($resolved) || $resolved === '') {
            return new self(self::UNKNOWN_ACTOR, null);
        }

        if (filter_var($resolved, FILTER_VALIDATE_IP) === false) {
            return new self(self::UNKNOWN_ACTOR, null);
        }

        $packed = inet_pton($resolved);

        if (!is_string($packed)) {
            return new self(self::UNKNOWN_ACTOR, null);
        }

        $canonical = inet_ntop($packed);

        if (!is_string($canonical) || $canonical === '') {
            return new self(self::UNKNOWN_ACTOR, null);
        }

        return new self(self::KNOWN_NETWORK_ACTOR, strtolower($canonical));
    }

    public static function unknown(): self
    {
        return new self(self::UNKNOWN_ACTOR, null);
    }

    public function kind(): string
    {
        return $this->kind;
    }

    public function is_known(): bool
    {
        return $this->kind === self::KNOWN_NETWORK_ACTOR;
    }

    /**
     * Canonical network address for in-package key derivation.
     *
     * @internal Same-process derivation only. Never persist,
     *     never emit in telemetry, logs, exceptions, or state.
     *     Unknown actors yield null (no address exists).
     */
    public function canonical_network_address(): ?string
    {
        return $this->canonical_network_address;
    }

    /**
     * Bounded safe metadata only: kind plus presence flags.
     * The address itself is never included.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'kind'     => $this->kind,
            'is_known' => $this->is_known(),
        ];
    }
}
