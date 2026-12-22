<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Filesystem;

/**
 * Pure path-string logic for the M5 scanner (M5.2 foundation).
 *
 * Centralizes every platform branch (drive letters, UNC, separators,
 * case rules, dot segments) so containment decisions never rely on
 * ad-hoc string prefix checks. Total functions: no I/O, no globals,
 * no symlinks — safe to unit-test on any OS.
 *
 * Flavor contract:
 * - `unix`: `/` separates; `\` is an ordinary filename character;
 *   comparison is case-sensitive.
 * - `windows`: `/` and `\` both separate; `C:` drives and UNC
 *   (`\\server\share`, `//server/share`) are absolute; comparison is
 *   case-insensitive (ASCII fold). A leading `//` is treated as UNC,
 *   which is the conservative reading on both platforms.
 */
final class PathNormalizer
{
    public const FLAVOR_UNIX = 'unix';

    public const FLAVOR_WINDOWS = 'windows';

    /**
     * Best-effort flavor guess for an arbitrary path string.
     *
     * Drive-letter prefixes, backslashes and leading double slashes
     * imply Windows; everything else implies Unix. Relative paths
     * without such markers default to Unix — callers that know the
     * root must pass the root flavor explicitly instead of guessing.
     */
    public static function detect_flavor(string $path): string
    {
        if (preg_match('/^[A-Za-z]:/', $path) === 1) {
            return self::FLAVOR_WINDOWS;
        }

        if (strpos($path, '\\') !== false) {
            return self::FLAVOR_WINDOWS;
        }

        if (strpos($path, '//') === 0) {
            return self::FLAVOR_WINDOWS;
        }

        return self::FLAVOR_UNIX;
    }

    /**
     * Whether the path is absolute under the given flavor.
     */
    public static function is_absolute(string $path, string $flavor): bool
    {
        if ($path === '') {
            return false;
        }

        if ($flavor === self::FLAVOR_WINDOWS) {
            if (preg_match('/^[A-Za-z]:[\/\\\\]/', $path) === 1) {
                return true;
            }

            if (strpos($path, '\\\\') === 0 || strpos($path, '//') === 0) {
                return true;
            }

            // Drive-rooted (`\foo`, `/foo`): absolute on the current drive.
            $first = $path[0];

            return $first === '\\' || $first === '/';
        }

        return $path[0] === '/';
    }

    /**
     * Lexically normalize an absolute path.
     *
     * Unifies separators to `/`, collapses duplicates (preserving a
     * UNC `//` prefix), resolves `.` segments, and clamps `..`
     * segments at the filesystem root. Case is preserved; comparison
     * handles case rules. Never touches the filesystem, never follows
     * links — lexical normalization cannot prove containment by
     * itself (see ScanRoot).
     */
    public static function normalize_absolute(string $path, string $flavor): string
    {
        if ($flavor === self::FLAVOR_WINDOWS) {
            $unified = str_replace('\\', '/', $path);
            $unc     = strpos($unified, '//') === 0;

            if (preg_match('/^[A-Za-z]:[\/\\\\]/', $unified) === 1) {
                $drive = strtoupper(substr($unified, 0, 2));
                $rest  = substr($unified, 2);

                if ($rest === '') {
                    $rest = '/';
                }

                $resolved = self::resolve_segments($rest);

                return $resolved === '/' ? $drive . '/' : $drive . $resolved;
            }

            if ($unc) {
                // `//server/share/...`: host+share are the authority head.
                $tail     = substr($unified, 2);
                $segments = self::split_segments($tail);
                $resolved = self::resolve_segment_stack($segments);

                if (count($resolved) < 2) {
                    return '//' . implode('/', $resolved);
                }

                $head = '//' . $resolved[0] . '/' . $resolved[1];
                $rest = array_slice($resolved, 2);

                return $rest === [] ? $head : $head . '/' . implode('/', $rest);
            }

            $resolved = self::resolve_segments($unified);

            return $resolved === '' ? '/' : $resolved;
        }

        return self::resolve_segments($path);
    }

    /**
     * Split a normalized absolute path into comparison segments.
     *
     * Returns [head, segments] where head is the authority part that
     * must match exactly before segment-prefix comparison: `''` on
     * Unix, the drive (`c:`) or UNC head (`//server/share`,
     * lowercased) on Windows.
     *
     * @return array{0:string, 1:string[]}
     */
    public static function split_absolute(string $normalized_absolute, string $flavor): array
    {
        if ($flavor === self::FLAVOR_WINDOWS) {
            if (preg_match('/^[A-Za-z]:[\/\\\\]/', $normalized_absolute) === 1) {
                $drive = strtolower(substr($normalized_absolute, 0, 2));
                $rest  = substr($normalized_absolute, 2);

                if ($rest === '') {
                    $rest = '/';
                }

                return [$drive, self::split_segments($rest)];
            }

            if (strpos($normalized_absolute, '//') === 0) {
                $segments = self::split_segments(substr($normalized_absolute, 2));

                if (count($segments) < 2) {
                    return [strtolower($normalized_absolute), []];
                }

                $head = '//' . strtolower($segments[0]) . '/' . strtolower($segments[1]);

                return [$head, array_slice($segments, 2)];
            }

            return ['', self::split_segments($normalized_absolute)];
        }

        return ['', self::split_segments($normalized_absolute)];
    }

    /**
     * Segment-prefix containment: does $root contain $candidate?
     *
     * Both inputs must already be normalized absolute paths in the
     * same flavor. Comparison is segment-wise (never prefix-string),
     * so `/var/www/site-evil` is not inside `/var/www/site`, and
     * case rules follow the flavor. Equal paths count as contained.
     */
    public static function contains(string $normalized_root, string $normalized_candidate, string $flavor): bool
    {
        list($root_head, $root_segments)           = self::split_absolute($normalized_root, $flavor);
        list($candidate_head, $candidate_segments) = self::split_absolute($normalized_candidate, $flavor);

        if ($root_head !== $candidate_head) {
            return false;
        }

        if (count($candidate_segments) < count($root_segments)) {
            return false;
        }

        foreach ($root_segments as $index => $segment) {
            $other = $candidate_segments[$index];

            if ($flavor === self::FLAVOR_WINDOWS) {
                if (strtolower($segment) !== strtolower($other)) {
                    return false;
                }

                continue;
            }

            if ($segment !== $other) {
                return false;
            }
        }

        return true;
    }

    /**
     * Relative path of $candidate under $root, or null when outside.
     */
    public static function relative_for(string $normalized_root, string $normalized_candidate, string $flavor): ?string
    {
        if (!self::contains($normalized_root, $normalized_candidate, $flavor)) {
            return null;
        }

        list(, $root_segments)      = self::split_absolute($normalized_root, $flavor);
        list(, $candidate_segments) = self::split_absolute($normalized_candidate, $flavor);

        $rest = array_slice($candidate_segments, count($root_segments));

        return implode('/', $rest);
    }

    /**
     * Split one path level into segments for the given flavor.
     *
     * @return string[]
     */
    public static function split_segments(string $path): array
    {
        $parts    = explode('/', $path);
        $segments = [];

        foreach ($parts as $part) {
            if ($part === '') {
                continue;
            }

            $segments[] = $part;
        }

        return $segments;
    }

    /**
     * Whether two normalized absolute paths name the same location
     * under flavor comparison rules (case-insensitive on Windows).
     */
    public static function same_absolute(string $first, string $second, string $flavor): bool
    {
        if ($flavor === self::FLAVOR_WINDOWS) {
            return strtolower($first) === strtolower($second);
        }

        return $first === $second;
    }

    /**
     * @return string Normalized path with `/` separators.
     */
    private static function resolve_segments(string $path): string
    {
        $absolute = strpos($path, '/') === 0;
        $stack    = self::resolve_segment_stack(self::split_segments($path));
        $joined   = implode('/', $stack);

        if ($absolute) {
            return '/' . $joined;
        }

        return $joined;
    }

    /**
     * @param string[] $segments
     * @return string[]
     */
    private static function resolve_segment_stack(array $segments): array
    {
        $stack = [];

        foreach ($segments as $segment) {
            if ($segment === '.') {
                continue;
            }

            if ($segment === '..') {
                // Clamp at root: popping past the root is absorbed, so
                // `normalize_absolute` can never produce an escape by
                // itself. Escape *detection* happens in FilesystemPath
                // (which refuses `..` outright) and ScanRoot containment.
                if ($stack !== []) {
                    array_pop($stack);
                }

                continue;
            }

            $stack[] = $segment;
        }

        return $stack;
    }
}
