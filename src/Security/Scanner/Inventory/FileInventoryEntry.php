<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Inventory;

use Kumaro\Shield\Security\Scanner\Filesystem\ScanZone;

/**
 * Immutable filesystem inventory record (M5.2 foundation).
 *
 * Bounded metadata only: identity (root-relative path), zone, kind,
 * size/mtime where known, mechanical extension, symlink state and
 * readability. Never contents, never hashes (integrity hashing
 * belongs to a later milestone), never absolute server paths.
 *
 * Symlink entries additionally carry a bounded link class
 * (INTERNAL/EXTERNAL/BROKEN/INDETERMINATE) — the raw target is never
 * stored, since external targets may name paths outside the root.
 */
final class FileInventoryEntry
{
    public const TYPE_FILE      = 'file';
    public const TYPE_DIRECTORY = 'directory';
    public const TYPE_SYMLINK   = 'symlink';
    public const TYPE_OTHER     = 'other';

    public const LINK_INTERNAL      = 'internal';
    public const LINK_EXTERNAL      = 'external';
    public const LINK_BROKEN        = 'broken';
    public const LINK_INDETERMINATE = 'indeterminate';

    /**
     * Maximum stored extension length; longer suffixes are truncated
     * (identity impact: none — extensions are hints, never verdicts).
     */
    public const MAX_EXTENSION_LENGTH = 32;

    /**
     * @var string
     */
    private $relative;

    /**
     * @var string
     */
    private $zone;

    /**
     * @var string
     */
    private $type;

    /**
     * @var int|null
     */
    private $size;

    /**
     * @var int|null
     */
    private $mtime;

    /**
     * @var string
     */
    private $extension;

    /**
     * @var bool
     */
    private $is_symlink;

    /**
     * @var bool
     */
    private $readable;

    /**
     * @var string|null
     */
    private $link_class;

    private function __construct(
        string $relative,
        string $zone,
        string $type,
        ?int $size,
        ?int $mtime,
        string $extension,
        bool $is_symlink,
        bool $readable,
        ?string $link_class
    ) {
        $this->relative   = $relative;
        $this->zone       = $zone;
        $this->type       = $type;
        $this->size       = $size;
        $this->mtime      = $mtime;
        $this->extension  = $extension;
        $this->is_symlink = $is_symlink;
        $this->readable   = $readable;
        $this->link_class = $link_class;
    }

    /**
     * @throws \InvalidArgumentException On malformed bounded metadata.
     */
    public static function create(
        string $relative,
        string $zone,
        string $type,
        ?int $size,
        ?int $mtime,
        string $extension,
        bool $is_symlink,
        bool $readable,
        ?string $link_class = null
    ): self {
        if ($relative === '' || strpos($relative, "\0") !== false) {
            throw new \InvalidArgumentException('Inventory entry relative path must be non-empty and NUL-free.');
        }

        ScanZone::assert_valid($zone);

        if ($type !== self::TYPE_FILE
            && $type !== self::TYPE_DIRECTORY
            && $type !== self::TYPE_SYMLINK
            && $type !== self::TYPE_OTHER) {
            throw new \InvalidArgumentException('Invalid inventory entry type.');
        }

        if ($size !== null && $size < 0) {
            throw new \InvalidArgumentException('Inventory entry size must be non-negative.');
        }

        if ($mtime !== null && $mtime < 0) {
            throw new \InvalidArgumentException('Inventory entry mtime must be non-negative.');
        }

        if ($is_symlink !== ($type === self::TYPE_SYMLINK)) {
            throw new \InvalidArgumentException('Symlink flag must match the symlink entry type.');
        }

        if ($link_class !== null && !$is_symlink) {
            throw new \InvalidArgumentException('Link class is only meaningful for symlink entries.');
        }

        if ($link_class !== null
            && $link_class !== self::LINK_INTERNAL
            && $link_class !== self::LINK_EXTERNAL
            && $link_class !== self::LINK_BROKEN
            && $link_class !== self::LINK_INDETERMINATE) {
            throw new \InvalidArgumentException('Invalid symlink class.');
        }

        return new self(
            $relative,
            $zone,
            $type,
            $size,
            $mtime,
            $extension,
            $is_symlink,
            $readable,
            $link_class
        );
    }

    /**
     * Mechanical extension extraction: lowercase suffix after the last
     * dot, no executable-safety inference (`file.php.jpg` → `jpg`,
     * `file.PHP` → `php`, `.htaccess` → ``, `archive.tar.gz` → `gz`).
     * M5.2 never classifies these as suspicious.
     */
    public static function extension_for(string $basename): string
    {
        $name = $basename;

        if (strpos($name, '/') !== false || strpos($name, "\0") !== false) {
            return '';
        }

        // Strip separators defensively; basenames never contain them.
        $flat = str_replace('\\', '/', $name);
        $slash = strrpos($flat, '/');
        $base  = $slash === false ? $flat : substr($flat, $slash + 1);

        if ($base === '' || $base === '.' || $base === '..') {
            return '';
        }

        // Leading-dot files (`.htaccess`) have no extension unless a
        // second dot exists (`.foo.bar` → `bar`).
        $dot = strrpos($base, '.');

        if ($dot === false) {
            return '';
        }

        if ($dot === 0) {
            $rest  = substr($base, 1);
            $next  = strrpos($rest, '.');
            $extension = $next === false ? '' : substr($rest, $next + 1);
        } else {
            $extension = substr($base, $dot + 1);
        }

        if ($extension === '') {
            return '';
        }

        $lowered = strtolower($extension);

        if (strlen($lowered) > self::MAX_EXTENSION_LENGTH) {
            $lowered = substr($lowered, 0, self::MAX_EXTENSION_LENGTH);
        }

        return $lowered;
    }

    public function relative(): string
    {
        return $this->relative;
    }

    public function zone(): string
    {
        return $this->zone;
    }

    public function type(): string
    {
        return $this->type;
    }

    public function size(): ?int
    {
        return $this->size;
    }

    public function mtime(): ?int
    {
        return $this->mtime;
    }

    public function extension(): string
    {
        return $this->extension;
    }

    public function is_symlink(): bool
    {
        return $this->is_symlink;
    }

    public function is_readable(): bool
    {
        return $this->readable;
    }

    public function link_class(): ?string
    {
        return $this->link_class;
    }
}
