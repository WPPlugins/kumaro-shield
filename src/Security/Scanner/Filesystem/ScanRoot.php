<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Filesystem;

/**
 * Authorized scan root (M5.2 foundation).
 *
 * The root is resolved once to its canonical real directory and every
 * later containment decision is segment-aware (never a naive
 * `strpos($path, $root) === 0` prefix check, which would accept
 * `/var/www/site-evil` inside `/var/www/site`).
 *
 * The domain never reads the `ABSPATH` global directly: production
 * composes via `from_abspath()`, tests inject isolated roots via
 * `from_canonical()` (shape-validated, existence unchecked — a test
 * seam for fake filesystems, never for production traversal).
 */
final class ScanRoot
{
    /**
     * @var string Normalized absolute canonical root (`/` separators).
     */
    private $canonical;

    /**
     * @var string PathNormalizer::FLAVOR_*.
     */
    private $flavor;

    private function __construct(string $canonical, string $flavor)
    {
        $this->canonical = $canonical;
        $this->flavor    = $flavor;
    }

    /**
     * Production factory: an existing directory on this machine.
     *
     * A root that is itself reached through a symlink resolves once
     * to the canonical target, which becomes the authority (common
     * Composer/Bedrock-style layouts keep working; descendants stay
     * under the no-traverse symlink policy).
     *
     * @throws InvalidScanRootException When the root is unusable.
     */
    public static function from_directory(string $path, ?string $flavor = null): self
    {
        if (strpos($path, "\0") !== false) {
            throw new InvalidScanRootException('Scan root must not contain NUL bytes.');
        }

        $resolved_flavor = $flavor !== null ? $flavor : PathNormalizer::detect_flavor($path);

        if ($resolved_flavor !== PathNormalizer::FLAVOR_UNIX && $resolved_flavor !== PathNormalizer::FLAVOR_WINDOWS) {
            throw new InvalidScanRootException('Scan root flavor must be unix or windows.');
        }

        if (!PathNormalizer::is_absolute($path, $resolved_flavor)) {
            throw new InvalidScanRootException('Scan root must be an absolute path.');
        }

        $real = @realpath($path);

        if (!is_string($real)) {
            throw new InvalidScanRootException('Scan root does not exist or cannot be resolved.');
        }

        if (@is_dir($real) !== true) {
            throw new InvalidScanRootException('Scan root must be a directory.');
        }

        return self::from_canonical(
            PathNormalizer::normalize_absolute($real, $resolved_flavor),
            $resolved_flavor
        );
    }

    /**
     * Test/composition seam: an already-canonical absolute path.
     *
     * Shape-validated (absolute, normalized, no traversal remainder)
     * but existence is NOT checked, so fake filesystems can supply
     * isolated roots. Production traversal must use
     * `from_directory()` / `from_abspath()` instead.
     *
     * @throws InvalidScanRootException When the shape is invalid.
     */
    public static function from_canonical(string $canonical_absolute, ?string $flavor = null): self
    {
        if (strpos($canonical_absolute, "\0") !== false) {
            throw new InvalidScanRootException('Scan root must not contain NUL bytes.');
        }

        $resolved_flavor = $flavor !== null ? $flavor : PathNormalizer::detect_flavor($canonical_absolute);

        if ($resolved_flavor !== PathNormalizer::FLAVOR_UNIX && $resolved_flavor !== PathNormalizer::FLAVOR_WINDOWS) {
            throw new InvalidScanRootException('Scan root flavor must be unix or windows.');
        }

        if (!PathNormalizer::is_absolute($canonical_absolute, $resolved_flavor)) {
            throw new InvalidScanRootException('Scan root must be an absolute path.');
        }

        $normalized = PathNormalizer::normalize_absolute($canonical_absolute, $resolved_flavor);

        if (!PathNormalizer::same_absolute($normalized, $canonical_absolute, $resolved_flavor)) {
            throw new InvalidScanRootException('Scan root must already be normalized (no dot segments, no duplicate separators).');
        }

        return new self($normalized, $resolved_flavor);
    }

    /**
     * WordPress composition: resolve the active install root.
     *
     * @throws InvalidScanRootException When ABSPATH is unavailable.
     */
    public static function from_abspath(): self
    {
        if (!defined('ABSPATH')) {
            throw new InvalidScanRootException('ABSPATH is not defined; no authorized scan root is available.');
        }

        $abspath = constant('ABSPATH');

        if (!is_string($abspath) || $abspath === '') {
            throw new InvalidScanRootException('ABSPATH is not a usable directory path.');
        }

        return self::from_directory($abspath);
    }

    public function canonical(): string
    {
        return $this->canonical;
    }

    public function flavor(): string
    {
        return $this->flavor;
    }

    /**
     * Single effective-target containment gate (M5.2A audit).
     *
     * The walker must consult this for EVERY node it intends to
     * descend into or emit as an ordinary entry — never only for
     * recognized symlinks. A null/unresolvable canonical target
     * fails closed: without proof of containment there is no
     * traversal and no ordinary emission.
     */
    public function contains_effective_target(?string $canonical_target): bool
    {
        if (!is_string($canonical_target)) {
            return false;
        }

        return $this->contains_absolute($canonical_target);
    }

    /**
     * Segment-aware containment for an absolute candidate path.
     *
     * The candidate is normalized internally (backslash/duplicate/
     * dot-segment tolerant), so callers passing platform-native
     * absolute paths cannot bypass the segment comparison. Symlink
     * targets must still be canonicalized by the caller first —
     * normalization is lexical and never resolves links.
     */
    public function contains_absolute(string $absolute): bool
    {
        if (strpos($absolute, "\0") !== false) {
            return false;
        }

        $unified = $this->flavor === PathNormalizer::FLAVOR_WINDOWS
            ? str_replace('\\', '/', $absolute)
            : $absolute;

        if (!PathNormalizer::is_absolute($unified, $this->flavor)) {
            return false;
        }

        return PathNormalizer::contains(
            $this->canonical,
            PathNormalizer::normalize_absolute($unified, $this->flavor),
            $this->flavor
        );
    }

    /**
     * Root-relative form of an absolute path, or null when outside.
     */
    public function relative_for(string $absolute): ?string
    {
        if (strpos($absolute, "\0") !== false) {
            return null;
        }

        $unified = $this->flavor === PathNormalizer::FLAVOR_WINDOWS
            ? str_replace('\\', '/', $absolute)
            : $absolute;

        if (!PathNormalizer::is_absolute($unified, $this->flavor)) {
            return null;
        }

        return PathNormalizer::relative_for(
            $this->canonical,
            PathNormalizer::normalize_absolute($unified, $this->flavor),
            $this->flavor
        );
    }

    /**
     * Resolve a caller-supplied relative path under this root.
     *
     * @throws PathEscapeException On traversal/absolute/drive input.
     */
    public function resolve_relative(string $relative): FilesystemPath
    {
        return FilesystemPath::from_relative($this, $relative);
    }
}
