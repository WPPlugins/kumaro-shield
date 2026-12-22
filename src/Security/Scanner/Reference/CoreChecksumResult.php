<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Reference;

/**
 * Checksum fetch outcome (M5.4 foundation).
 *
 * AVAILABLE carries a validated manifest. Every other status
 * carries no manifest and must never be read as compromise (or as
 * verification): UNAVAILABLE is transient (retryable), INVALID is a
 * fail-closed schema violation, UNSUPPORTED_VERSION is the
 * authority's definitive "no checksums for this version-or-locale"
 * (OBSERVED: HTTP 200 with `{"checksums":false}` — the service does
 * not distinguish which half of the identity it dislikes, so neither
 * do we).
 */
final class CoreChecksumResult
{
    public const AVAILABLE           = 'available';
    public const UNAVAILABLE         = 'unavailable';
    public const INVALID_RESPONSE    = 'invalid_response';
    public const UNSUPPORTED_VERSION = 'unsupported_version';

    /**
     * @var string
     */
    private $status;

    /**
     * @var WordPressCoreIdentity
     */
    private $identity;

    /**
     * @var CoreChecksumManifest|null
     */
    private $manifest;

    private function __construct(string $status, WordPressCoreIdentity $identity, ?CoreChecksumManifest $manifest)
    {
        $this->status   = $status;
        $this->identity = $identity;
        $this->manifest = $manifest;
    }

    /**
     * @throws \InvalidArgumentException On status/manifest mismatch.
     */
    public static function create(string $status, WordPressCoreIdentity $identity, ?CoreChecksumManifest $manifest): self
    {
        if ($status !== self::AVAILABLE
            && $status !== self::UNAVAILABLE
            && $status !== self::INVALID_RESPONSE
            && $status !== self::UNSUPPORTED_VERSION) {
            throw new \InvalidArgumentException('Invalid checksum result status.');
        }

        if (($status === self::AVAILABLE) !== ($manifest !== null)) {
            throw new \InvalidArgumentException('Manifest must accompany AVAILABLE only.');
        }

        if ($manifest !== null && !$manifest->identity()->equals($identity)) {
            throw new \InvalidArgumentException('Manifest identity must match the requested identity.');
        }

        return new self($status, $identity, $manifest);
    }

    public static function unavailable(WordPressCoreIdentity $identity): self
    {
        return new self(self::UNAVAILABLE, $identity, null);
    }

    public static function invalid(WordPressCoreIdentity $identity): self
    {
        return new self(self::INVALID_RESPONSE, $identity, null);
    }

    public static function unsupported(WordPressCoreIdentity $identity): self
    {
        return new self(self::UNSUPPORTED_VERSION, $identity, null);
    }

    public function status(): string
    {
        return $this->status;
    }

    public function is_available(): bool
    {
        return $this->status === self::AVAILABLE;
    }

    public function identity(): WordPressCoreIdentity
    {
        return $this->identity;
    }

    public function manifest(): ?CoreChecksumManifest
    {
        return $this->manifest;
    }
}
