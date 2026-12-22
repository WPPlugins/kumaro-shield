<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Filesystem;

/**
 * Bounded immutable path value object (M5.2 foundation).
 *
 * One object, three safe views: the logical root-relative path
 * (identity for persistence/display/finding keys), the normalized
 * absolute path (transient local use only — never persisted), and a
 * bounded display-safe rendering (control characters neutralized,
 * length-capped; the internal identity is never altered).
 *
 * Fail-closed construction: NUL bytes, empty input, absolute paths,
 * drive/UNC switching and ANY `..` segment are refused outright
 * rather than normalized away, so no normalization quirk can smuggle
 * an escape past validation. Real-target containment stays with
 * ScanRoot, which callers must consult for symlink/canonical checks.
 */
final class FilesystemPath
{
    /**
     * Maximum display rendering length in characters.
     */
    public const DISPLAY_MAX_LENGTH = 512;

    /**
     * @var ScanRoot
     */
    private $root;

    /**
     * @var string Root-relative path with `/` separators.
     */
    private $relative;

    private function __construct(ScanRoot $root, string $relative)
    {
        $this->root     = $root;
        $this->relative = $relative;
    }

    /**
     * @throws PathEscapeException        On traversal/absolute/drive input.
     * @throws \InvalidArgumentException  On empty or malformed input.
     */
    public static function from_relative(ScanRoot $root, string $relative): self
    {
        if (strpos($relative, "\0") !== false) {
            throw new PathEscapeException('Path must not contain NUL bytes.');
        }

        if ($relative === '') {
            throw new \InvalidArgumentException('Relative path must not be empty.');
        }

        $flavor = $root->flavor();

        if (PathNormalizer::is_absolute($relative, $flavor)) {
            throw new PathEscapeException('Absolute paths are never accepted as relative scanner input.');
        }

        if (self::looks_like_unc_or_drive($relative, $flavor)) {
            throw new PathEscapeException('Drive or UNC paths are never accepted as relative scanner input.');
        }

        $segments = $flavor === PathNormalizer::FLAVOR_WINDOWS
            ? preg_split('/[\/\\\\]+/', $relative)
            : explode('/', $relative);

        if (!is_array($segments)) {
            throw new \InvalidArgumentException('Relative path could not be parsed.');
        }

        $clean = [];

        foreach ($segments as $segment) {
            if ($segment === '' || $segment === '.') {
                continue;
            }

            if ($segment === '..') {
                throw new PathEscapeException('Parent traversal (..) is never accepted in scanner paths.');
            }

            if ($flavor === PathNormalizer::FLAVOR_WINDOWS && strpos($segment, ':') !== false) {
                throw new PathEscapeException('Drive switching is never accepted in scanner paths.');
            }

            if ($flavor === PathNormalizer::FLAVOR_WINDOWS && strpbrk($segment, '*?<>|') !== false) {
                throw new \InvalidArgumentException('Relative path contains characters illegal on Windows.');
            }

            $clean[] = $segment;
        }

        if ($clean === []) {
            throw new \InvalidArgumentException('Relative path names no file or directory.');
        }

        return new self($root, implode('/', $clean));
    }

    /**
     * Logical root-relative identity (persistable, displayable).
     */
    public function relative(): string
    {
        return $this->relative;
    }

    /**
     * Normalized absolute path for transient local use only.
     */
    public function absolute(): string
    {
        $canonical = $this->root->canonical();

        if ($canonical === '/') {
            return '/' . $this->relative;
        }

        return $canonical . '/' . $this->relative;
    }

    public function root(): ScanRoot
    {
        return $this->root;
    }

    /**
     * Bounded display rendering: control characters become `?` and
     * output is capped, so malicious filenames cannot inject
     * markup/control sequences at a future presentation boundary.
     * The canonical identity is never altered by this method.
     */
    public function display(): string
    {
        $safe = preg_replace('/[\x00-\x1F\x7F]/', '?', $this->relative);

        if (!is_string($safe)) {
            $safe = $this->relative;
        }

        if (strlen($safe) > self::DISPLAY_MAX_LENGTH) {
            // Byte-safe cap: the ellipsis occupies 3 bytes in UTF-8.
            $safe = substr($safe, 0, self::DISPLAY_MAX_LENGTH - 3) . '…';
        }

        return $safe;
    }

    private static function looks_like_unc_or_drive(string $relative, string $flavor): bool
    {
        if (preg_match('/^[A-Za-z]:/', $relative) === 1) {
            return true;
        }

        if ($flavor === PathNormalizer::FLAVOR_WINDOWS) {
            return strpos($relative, '\\\\') === 0 || strpos($relative, '//') === 0;
        }

        return false;
    }
}
