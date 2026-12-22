<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Filesystem;

/**
 * Single filesystem node metadata (M5.2 foundation).
 *
 * Metadata-only: kind, readability, size and mtime — never contents.
 * Reads are fallible by design, so every node carries a status:
 * per-entry failures become bounded inventory metadata instead of
 * scanner-wide exceptions. Symlinks are reported as links without
 * following them (kind OTHER, size/mtime unknown) so no target is
 * ever touched through link traversal.
 */
final class FilesystemNode
{
    public const KIND_FILE  = 'file';
    public const KIND_DIR   = 'dir';
    public const KIND_OTHER = 'other';

    public const STATUS_OK          = 'ok';
    public const STATUS_UNREADABLE  = 'unreadable';
    public const STATUS_DISAPPEARED = 'disappeared';
    public const STATUS_STAT_FAILED = 'stat_failed';

    /**
     * @var string Absolute path as probed (never persisted).
     */
    private $absolute;

    /**
     * @var string KIND_*.
     */
    private $kind;

    /**
     * @var bool
     */
    private $is_link;

    /**
     * @var bool
     */
    private $readable;

    /**
     * @var int|null
     */
    private $size;

    /**
     * @var int|null
     */
    private $mtime;

    /**
     * @var string STATUS_*.
     */
    private $status;

    private function __construct(
        string $absolute,
        string $kind,
        bool $is_link,
        bool $readable,
        ?int $size,
        ?int $mtime,
        string $status
    ) {
        $this->absolute  = $absolute;
        $this->kind      = $kind;
        $this->is_link   = $is_link;
        $this->readable  = $readable;
        $this->size      = $size;
        $this->mtime     = $mtime;
        $this->status    = $status;
    }

    public static function file(string $absolute, bool $readable, ?int $size, ?int $mtime): self
    {
        return new self($absolute, self::KIND_FILE, false, $readable, $size, $mtime, self::STATUS_OK);
    }

    public static function directory(string $absolute, bool $readable, ?int $mtime): self
    {
        return new self($absolute, self::KIND_DIR, false, $readable, null, $mtime, self::STATUS_OK);
    }

    public static function other(string $absolute, bool $readable): self
    {
        return new self($absolute, self::KIND_OTHER, false, $readable, null, null, self::STATUS_OK);
    }

    public static function symlink(string $absolute, bool $readable): self
    {
        return new self($absolute, self::KIND_OTHER, true, $readable, null, null, self::STATUS_OK);
    }

    public static function error(string $absolute, string $status): self
    {
        if ($status !== self::STATUS_UNREADABLE
            && $status !== self::STATUS_DISAPPEARED
            && $status !== self::STATUS_STAT_FAILED) {
            throw new \InvalidArgumentException('Invalid filesystem node error status.');
        }

        return new self($absolute, self::KIND_OTHER, false, false, null, null, $status);
    }

    public function absolute(): string
    {
        return $this->absolute;
    }

    public function kind(): string
    {
        return $this->kind;
    }

    public function is_link(): bool
    {
        return $this->is_link;
    }

    public function is_readable(): bool
    {
        return $this->readable;
    }

    public function size(): ?int
    {
        return $this->size;
    }

    public function mtime(): ?int
    {
        return $this->mtime;
    }

    public function status(): string
    {
        return $this->status;
    }

    public function is_ok(): bool
    {
        return $this->status === self::STATUS_OK;
    }
}
