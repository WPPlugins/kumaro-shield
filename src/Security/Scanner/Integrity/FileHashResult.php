<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Integrity;

/**
 * Single-file hash outcome (M5.4 foundation).
 *
 * OK carries a complete MD5 digest of stable bytes. Every other
 * status carries no digest — partial reads are never compared, and
 * failure is never malware: UNREADABLE / DISAPPEARED / HASH_FAILED
 * are I/O facts, TOO_LARGE is a bounded skip before any read, and
 * UNSTABLE means the bytes moved under us (size or mtime changed
 * across the stream). TYPE_CHANGED and UNSAFE_TARGET are decided
 * by the evaluator's fresh revalidation, not here.
 */
final class FileHashResult
{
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
     * @var string|null Complete MD5 digest, or null unless OK.
     */
    private $digest;

    /**
     * @var int Actually streamed bytes (charges the byte budget
     *   honestly, including failed partial reads).
     */
    private $bytes_read;

    /**
     * @var int|null Pre-read size, when known.
     */
    private $size_before;

    private function __construct(string $status, ?string $digest, int $bytes_read, ?int $size_before)
    {
        $this->status      = $status;
        $this->digest      = $digest;
        $this->bytes_read  = $bytes_read;
        $this->size_before = $size_before;
    }

    /**
     * @throws \InvalidArgumentException On status/digest mismatch.
     */
    public static function create(string $status, ?string $digest, int $bytes_read, ?int $size_before): self
    {
        if ($status !== self::OK
            && $status !== self::UNREADABLE
            && $status !== self::DISAPPEARED
            && $status !== self::HASH_FAILED
            && $status !== self::TOO_LARGE
            && $status !== self::UNSTABLE) {
            throw new \InvalidArgumentException('Invalid file hash status.');
        }

        if ($bytes_read < 0) {
            throw new \InvalidArgumentException('Bytes read must be non-negative.');
        }

        if ($size_before !== null && $size_before < 0) {
            throw new \InvalidArgumentException('Size must be non-negative.');
        }

        if ($status === self::OK) {
            if (!is_string($digest) || preg_match('/^[0-9a-f]{32}$/', $digest) !== 1) {
                throw new \InvalidArgumentException('OK hash results require a complete MD5 digest.');
            }
        } elseif ($digest !== null) {
            throw new \InvalidArgumentException('Only OK hash results may carry a digest.');
        }

        return new self($status, $digest, $bytes_read, $size_before);
    }

    public static function ok(string $digest, int $bytes_read, ?int $size_before): self
    {
        return self::create(self::OK, $digest, $bytes_read, $size_before);
    }

    public static function failure(string $status, int $bytes_read = 0, ?int $size_before = null): self
    {
        return self::create($status, null, $bytes_read, $size_before);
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

    public function bytes_read(): int
    {
        return $this->bytes_read;
    }

    public function size_before(): ?int
    {
        return $this->size_before;
    }
}
