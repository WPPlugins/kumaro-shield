<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Component;

use Kumaro\Shield\Security\Scanner\Filesystem\InvalidScanRootException;
use Kumaro\Shield\Security\Scanner\Filesystem\PathNormalizer;

/**
 * Server-resolved component scope (M5.5 foundation).
 *
 * One component's read authority: either a directory (regular
 * plugins, themes, directory mu-plugins — every manifest path must
 * stay inside it) or one exact file (single-file plugins, where the
 * scope is the plugin file itself plus no inferred siblings).
 *
 * Containment is segment-aware via PathNormalizer, never a string
 * prefix — so `/plugins/foo-pro` is NOT inside `/plugins/foo`
 * (the component-root prefix trap). Case follows the root flavor:
 * colliding names fail closed on Windows, stay distinct on Unix.
 * Like ScanRoot, this is shape authority only: freshness (symlink
 * swaps, mid-scan moves) is re-proven per read through the global
 * ScanRoot plus the reader's canonical target, never assumed from
 * this object.
 */
final class ComponentRoot
{
    public const KIND_DIRECTORY = 'directory';
    public const KIND_FILE      = 'file';

    public const MAX_PATH_LENGTH = 512;

    /**
     * @var string Normalized absolute scope (`/` separators).
     */
    private $canonical;

    /**
     * @var string PathNormalizer::FLAVOR_*.
     */
    private $flavor;

    /**
     * @var string KIND_*.
     */
    private $kind;

    private function __construct(string $canonical, string $flavor, string $kind)
    {
        $this->canonical = $canonical;
        $this->flavor    = $flavor;
        $this->kind      = $kind;
    }

    /**
     * @throws InvalidScanRootException On unusable scope.
     */
    public static function from_absolute(string $canonical_absolute, string $flavor, string $kind): self
    {
        if ($kind !== self::KIND_DIRECTORY && $kind !== self::KIND_FILE) {
            throw new InvalidScanRootException('Component scope kind must be directory or file.');
        }

        if (strpos($canonical_absolute, "\0") !== false) {
            throw new InvalidScanRootException('Component scope must not contain NUL bytes.');
        }

        if ($flavor !== PathNormalizer::FLAVOR_UNIX && $flavor !== PathNormalizer::FLAVOR_WINDOWS) {
            throw new InvalidScanRootException('Component scope flavor must be unix or windows.');
        }

        if (!PathNormalizer::is_absolute($canonical_absolute, $flavor)) {
            throw new InvalidScanRootException('Component scope must be an absolute path.');
        }

        $normalized = PathNormalizer::normalize_absolute($canonical_absolute, $flavor);

        if (!PathNormalizer::same_absolute($normalized, $canonical_absolute, $flavor)) {
            throw new InvalidScanRootException('Component scope must already be normalized.');
        }

        return new self($normalized, $flavor, $kind);
    }

    /**
     * Production composition: a server-reported absolute path in
     * native separators (backslashes on Windows). Unifies
     * separators, then enforces the same normalized-shape contract
     * as from_absolute — dot segments or duplicate separators
     * still refuse; only the platform-native separator spelling is
     * forgiven, never structural sloppiness.
     *
     * @throws InvalidScanRootException On unusable scope.
     */
    public static function from_server_path(string $absolute_path, string $flavor, string $kind): self
    {
        if ($flavor !== PathNormalizer::FLAVOR_UNIX && $flavor !== PathNormalizer::FLAVOR_WINDOWS) {
            throw new InvalidScanRootException('Component scope flavor must be unix or windows.');
        }

        $unified = $flavor === PathNormalizer::FLAVOR_WINDOWS
            ? str_replace('\\', '/', $absolute_path)
            : $absolute_path;

        return self::from_absolute($unified, $flavor, $kind);
    }

    public function canonical(): string
    {
        return $this->canonical;
    }

    public function flavor(): string
    {
        return $this->flavor;
    }

    public function kind(): string
    {
        return $this->kind;
    }

    /**
     * Segment-aware containment for an absolute candidate.
     * Directory scopes contain their segment-descendants; file
     * scopes contain exactly themselves (flavor comparison).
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

        $normalized = PathNormalizer::normalize_absolute($unified, $this->flavor);

        if ($this->kind === self::KIND_FILE) {
            return PathNormalizer::same_absolute($normalized, $this->canonical, $this->flavor);
        }

        return PathNormalizer::contains($this->canonical, $normalized, $this->flavor);
    }

    /**
     * Component-relative form of an absolute path, or null when
     * outside the scope. File scopes answer exactly their own
     * basename — the single allowed manifest identity.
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

        $normalized = PathNormalizer::normalize_absolute($unified, $this->flavor);

        if ($this->kind === self::KIND_FILE) {
            if (!PathNormalizer::same_absolute($normalized, $this->canonical, $this->flavor)) {
                return null;
            }

            $position = strrpos($this->canonical, '/');

            if ($position === false) {
                return null;
            }

            return substr($this->canonical, $position + 1);
        }

        return PathNormalizer::relative_for($this->canonical, $normalized, $this->flavor);
    }

    /**
     * Resolve a manifest-relative path inside this scope, or null
     * when the reference path must not become read authority
     * (traversal, absolute, drive, backslash, wrong file identity).
     * Callers treat null as fail-closed: no hash, no comparison.
     */
    public function resolve_relative(string $relative): ?string
    {
        if (!self::is_safe_reference_path($relative)) {
            return null;
        }

        if ($this->kind === self::KIND_FILE) {
            if (!self::same_relative($relative, $this->basename(), $this->flavor)) {
                return null;
            }

            return $this->canonical;
        }

        $candidate = PathNormalizer::normalize_absolute($this->canonical . '/' . $relative, $this->flavor);

        if (!PathNormalizer::contains($this->canonical, $candidate, $this->flavor)) {
            return null;
        }

        return $candidate;
    }

    /**
     * @return string Basename of the canonical scope.
     */
    private function basename(): string
    {
        $position = strrpos($this->canonical, '/');

        if ($position === false) {
            return $this->canonical;
        }

        return substr($this->canonical, $position + 1);
    }

    private static function same_relative(string $first, string $second, string $flavor): bool
    {
        if ($flavor === PathNormalizer::FLAVOR_WINDOWS) {
            return strtolower($first) === strtolower($second);
        }

        return $first === $second;
    }

    /**
     * Reference-path shape: API slash-separated identities only.
     * Mirrors the manifest rule so scope resolution and manifest
     * validation can never disagree about what a path means.
     */
    private static function is_safe_reference_path(string $path): bool
    {
        if ($path === '' || strlen($path) > self::MAX_PATH_LENGTH || strpos($path, "\0") !== false) {
            return false;
        }

        if (strpos($path, '\\') !== false) {
            return false;
        }

        if ($path[0] === '/' || substr($path, -1) === '/') {
            return false;
        }

        if (strpos($path, '//') !== false) {
            return false;
        }

        if (preg_match('/^[A-Za-z]:/', $path) === 1) {
            return false;
        }

        $segments = explode('/', $path);

        foreach ($segments as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..') {
                return false;
            }
        }

        return true;
    }
}
