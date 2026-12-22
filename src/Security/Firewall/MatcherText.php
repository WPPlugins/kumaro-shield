<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Shared bounded text primitives for rule matchers (M6.3).
 *
 * Manual byte operations only — no regex anywhere in the rule
 * engine, not even for static validation, so the engine stays
 * structurally free of ReDoS surface. All helpers are pure,
 * total on bounded strings, and case handling is ASCII-only
 * (documented: Unicode-homoglyph evasion is out of scope for
 * the v1 validation set).
 */
final class MatcherText
{
    private function __construct()
    {
    }

    public static function lower(string $text): string
    {
        return strtolower($text);
    }

    public static function contains(string $haystack, string $needle): bool
    {
        if ($needle === '') {
            return false;
        }

        return strpos($haystack, $needle) !== false;
    }

    /**
     * Split into lowercase alphanumeric tokens ([a-z0-9_]),
     * dropping empties. Bounded by input length; no recursion.
     *
     * @return array<int,string>
     */
    public static function tokens(string $lower_text): array
    {
        $tokens  = [];
        $current = '';
        $length  = strlen($lower_text);

        for ($i = 0; $i < $length; $i++) {
            $byte = ord($lower_text[$i]);
            $ok   = ($byte >= 97 && $byte <= 122)
                || ($byte >= 48 && $byte <= 57)
                || $lower_text[$i] === '_';

            if ($ok) {
                $current .= $lower_text[$i];

                continue;
            }

            if ($current !== '') {
                $tokens[] = $current;
                $current  = '';
            }
        }

        if ($current !== '') {
            $tokens[] = $current;
        }

        return $tokens;
    }

    /**
     * Whether any token equals one of the candidates.
     *
     * @param array<int,string> $tokens
     * @param array<int,string> $candidates Lowercase candidates.
     */
    public static function has_token(array $tokens, array $candidates): bool
    {
        foreach ($tokens as $token) {
            if (in_array($token, $candidates, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Split a path-like text on both separators for exact
     * dot-segment analysis. Literal '..' segments prove
     * collapsible structure; '...' and friends do not.
     *
     * @return array<int,string>
     */
    public static function path_segments(string $text): array
    {
        $segments = [];
        $current  = '';
        $length   = strlen($text);

        for ($i = 0; $i < $length; $i++) {
            if ($text[$i] === '/' || $text[$i] === '\\') {
                $segments[] = $current;
                $current    = '';

                continue;
            }

            $current .= $text[$i];
        }

        $segments[] = $current;

        return $segments;
    }

    /**
     * @param array<int,string> $segments
     */
    public static function has_dot_segment(array $segments): bool
    {
        foreach ($segments as $segment) {
            if ($segment === '..') {
                return true;
            }
        }

        return false;
    }
}
