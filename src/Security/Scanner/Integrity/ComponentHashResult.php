<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Integrity;

/**
 * Single component-file hash outcome (M5.5 foundation).
 *
 * Mirrors FileHashResult discipline exactly — OK carries a
 * complete digest of stable bytes, every other status carries no
 * digest — extended to the two upstream algorithms the plugin
 * checksum authority publishes (OBSERVED: md5 plus sha256 per
 * file). The algorithm tags which list the digest was compared
 * against; OK digests must match their algorithm's shape, so a
 * truncated or confused digest can never compare.
 */
final class ComponentHashResult
{
    public const ALGORITHM_MD5    = 'md5';
    public const ALGORITHM_SHA256 = 'sha256';

    public const OK          = 'ok';
    public const UNREADABLE  = 'unreadable';
    public const DISAPPEARED = 'disappeared';
    public const HASH_FAILED = 'hash_failed';
    public const TOO_LARGE   = 'too_large';
    public const UNSTABLE    = 'unstable';

    /**
     * @var string
     */
    private $status;

    /**
     * @var string|null Complete digest, or null unless OK.
     */
    private $digest;

    /**
     * @var string ALGORITHM_* (meaningful for OK results).
     */
    private $algorithm;

    /**
     * @var int Actually streamed bytes (charges the byte budget
     *   honestly, including failed partial reads).
     */
    private $bytes_read;

    /**
     * @var int|null Pre-read size, when known.
     */
    private $size_before;

    private function __construct(string $status, ?string $digest, string $algorithm, int $bytes_read, ?int $size_before)
    {
        $this->status      = $status;
        $this->digest      = $digest;
        $this->algorithm   = $algorithm;
        $this->bytes_read  = $bytes_read;
        $this->size_before = $size_before;
    }

    /**
     * @throws \InvalidArgumentException On status/digest/algorithm mismatch.
     */
    public static function create(string $status, ?string $digest, string $algorithm, int $bytes_read, ?int $size_before): self
    {
        if ($algorithm !== self::ALGORITHM_MD5 && $algorithm !== self::ALGORITHM_SHA256) {
            throw new \InvalidArgumentException('Invalid component hash algorithm.');
        }

        if ($status !== self::OK
            && $status !== self::UNREADABLE
            && $status !== self::DISAPPEARED
            && $status !== self::HASH_FAILED
            && $status !== self::TOO_LARGE
            && $status !== self::UNSTABLE) {
            throw new \InvalidArgumentException('Invalid component hash status.');
        }

        if ($bytes_read < 0) {
            throw new \InvalidArgumentException('Bytes read must be non-negative.');
        }

        if ($size_before !== null && $size_before < 0) {
            throw new \InvalidArgumentException('Size must be non-negative.');
        }

        if ($status === self::OK) {
            $pattern = $algorithm === self::ALGORITHM_SHA256 ? '/^[0-9a-f]{64}$/' : '/^[0-9a-f]{32}$/';

            if (!is_string($digest) || preg_match($pattern, $digest) !== 1) {
                throw new \InvalidArgumentException('OK component hash results require a complete digest for their algorithm.');
            }
        } elseif ($digest !== null) {
            throw new \InvalidArgumentException('Only OK component hash results may carry a digest.');
        }

        return new self($status, $digest, $algorithm, $bytes_read, $size_before);
    }

    public static function ok(string $digest, string $algorithm, int $bytes_read, ?int $size_before): self
    {
        return self::create(self::OK, $digest, $algorithm, $bytes_read, $size_before);
    }

    public static function failure(string $status, string $algorithm, int $bytes_read = 0, ?int $size_before = null): self
    {
        return self::create($status, null, $algorithm, $bytes_read, $size_before);
    }

    public function status(): string
    {
        return $this->status;
    }

    public function is_ok(): bool
    {
        return $this->status === self::OK;
    }

    public function digest(): ?string
    {
        return $this->digest;
    }

    public function algorithm(): string
    {
        return $this->algorithm;
    }

    public function bytes_read(): int
    {
        return $this->bytes_read;
    }

    public function size_before(): ?int
    {
        return $this->size_before;
    }
}
