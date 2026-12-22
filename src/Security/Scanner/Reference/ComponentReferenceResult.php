<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Reference;

use Kumaro\Shield\Security\Scanner\Component\ComponentIdentity;

/**
 * Component reference fetch outcome (M5.5 foundation).
 *
 * AVAILABLE carries a validated manifest bound to the requested
 * slug+version. Every other status carries no manifest and must
 * never be read as compromise (or as verification):
 *
 * - UNAVAILABLE is transient (transport failure, non-404 HTTP
 *   error, exhausted session request budget): retryable, never a
 *   verdict.
 * - UNSUPPORTED is the authority's definitive "no reference for
 *   this identity": component kinds without an endpoint (themes,
 *   child themes, mu-plugins, drop-ins — OBSERVED: no theme
 *   checksum endpoint exists) and HTTP 404 answers (OBSERVED:
 *   unknown slug and unknown version both 404; the service does
 *   not distinguish, so neither do we). Memoized per session.
 * - INVALID is a fail-closed schema or echo-binding violation:
 *   the bytes came back but must not become trust.
 * - IDENTITY_UNCERTAIN means the local identity itself cannot
 *   address a reference (uncertain slug or unknown version): no
 *   HTTP request was fired, so there is nothing to retry at the
 *   transport layer — fix the identity, not the network.
 */
final class ComponentReferenceResult
{
    public const AVAILABLE          = 'available';
    public const UNAVAILABLE        = 'unavailable';
    public const UNSUPPORTED        = 'unsupported';
    public const INVALID_RESPONSE   = 'invalid_response';
    public const IDENTITY_UNCERTAIN = 'identity_uncertain';

    public const REASON_AVAILABLE        = 'available';
    public const REASON_TRANSPORT        = 'transport_error';
    public const REASON_HTTP_ERROR       = 'http_error';
    public const REASON_NOT_FOUND        = 'not_found';
    public const REASON_TYPE_UNSUPPORTED = 'type_unsupported';
    public const REASON_IDENTITY         = 'identity_uncertain';
    public const REASON_BUDGET_DEFERRED  = 'request_budget_deferred';
    public const REASON_SCHEMA           = 'schema_violation';

    /**
     * @var string
     */
    private $status;

    /**
     * @var ComponentIdentity
     */
    private $identity;

    /**
     * @var ComponentReferenceManifest|null
     */
    private $manifest;

    /**
     * @var string Bounded machine-readable cause.
     */
    private $reason;

    private function __construct(string $status, ComponentIdentity $identity, ?ComponentReferenceManifest $manifest, string $reason)
    {
        $this->status   = $status;
        $this->identity = $identity;
        $this->manifest = $manifest;
        $this->reason   = $reason;
    }

    /**
     * @throws \InvalidArgumentException On status/manifest/reason mismatch.
     */
    public static function create(string $status, ComponentIdentity $identity, ?ComponentReferenceManifest $manifest, string $reason): self
    {
        if ($status !== self::AVAILABLE
            && $status !== self::UNAVAILABLE
            && $status !== self::UNSUPPORTED
            && $status !== self::INVALID_RESPONSE
            && $status !== self::IDENTITY_UNCERTAIN) {
            throw new \InvalidArgumentException('Invalid component reference status.');
        }

        if (($status === self::AVAILABLE) !== ($manifest !== null)) {
            throw new \InvalidArgumentException('Manifest must accompany AVAILABLE only.');
        }

        if ($manifest !== null && !$manifest->identity()->equals($identity)) {
            throw new \InvalidArgumentException('Manifest identity must match the requested identity.');
        }

        if ($reason !== self::REASON_AVAILABLE
            && $reason !== self::REASON_TRANSPORT
            && $reason !== self::REASON_HTTP_ERROR
            && $reason !== self::REASON_NOT_FOUND
            && $reason !== self::REASON_TYPE_UNSUPPORTED
            && $reason !== self::REASON_IDENTITY
            && $reason !== self::REASON_BUDGET_DEFERRED
            && $reason !== self::REASON_SCHEMA) {
            throw new \InvalidArgumentException('Invalid component reference reason.');
        }

        return new self($status, $identity, $manifest, $reason);
    }

    public static function available(ComponentIdentity $identity, ComponentReferenceManifest $manifest): self
    {
        return self::create(self::AVAILABLE, $identity, $manifest, self::REASON_AVAILABLE);
    }

    public static function unavailable(ComponentIdentity $identity, string $reason): self
    {
        return self::create(self::UNAVAILABLE, $identity, null, $reason);
    }

    public static function unsupported(ComponentIdentity $identity, string $reason): self
    {
        return self::create(self::UNSUPPORTED, $identity, null, $reason);
    }

    public static function invalid(ComponentIdentity $identity): self
    {
        return self::create(self::INVALID_RESPONSE, $identity, null, self::REASON_SCHEMA);
    }

    public static function identity_uncertain(ComponentIdentity $identity): self
    {
        return self::create(self::IDENTITY_UNCERTAIN, $identity, null, self::REASON_IDENTITY);
    }

    public function status(): string
    {
        return $this->status;
    }

    public function is_available(): bool
    {
        return $this->status === self::AVAILABLE;
    }

    public function identity(): ComponentIdentity
    {
        return $this->identity;
    }

    public function manifest(): ?ComponentReferenceManifest
    {
        return $this->manifest;
    }

    public function reason(): string
    {
        return $this->reason;
    }
}
