<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Bounded path normalization pipeline (M6.2).
 *
 * NORMALIZATION != SANITIZATION: this produces deterministic
 * inspection representations and never mutates the WordPress
 * request. NORMALIZED_VALUE != TRUSTED_VALUE: outputs remain
 * untrusted client input.
 *
 * Pipeline per input (all steps on bounded buffers):
 *  1. Truncate to MAX_PATH_BYTES (flagged, never silent).
 *  2. One percent-decode pass; malformed sequences are preserved
 *     literally and flagged (never recovered recursively).
 *  3. NUL bytes are stripped from inspection outputs and recorded
 *     as a structural flag (never passed downstream).
 *  4. Backslash folding + duplicate-separator collapse + lexical
 *     dot-segment resolution on the normalized view only.
 *  5. An optional second decode pass exposes double-encoding
 *     evidence; the ceiling is MAX_DECODE_PASSES (2). Triple
 *     encoding never collapses — it stays encoded by construction.
 *
 * Raw and normalized views are both retained so later rules can
 * distinguish the encoded shape from the plain shape instead of
 * having evidence erased by destructive normalization. No Unicode
 * normalization is applied: the intl extension is not a plugin
 * dependency, so UTF-8 validity is exposed as a flag and bounded
 * bytes are preserved as-is (documented limitation).
 */
final class PathNormalizer
{
    private function __construct()
    {
    }

    public static function normalize(string $raw): RequestPath
    {
        $was_truncated = strlen($raw) > FirewallBounds::MAX_PATH_BYTES;
        $bounded       = $was_truncated ? substr($raw, 0, FirewallBounds::MAX_PATH_BYTES) : $raw;

        $had_encoded = strpos($bounded, '%') !== false;

        $invalid_first = false;
        $null_first    = false;
        $first = self::decode_once($bounded, $invalid_first);
        $first = self::strip_nulls($first, $null_first);
        $normalized = self::fold_and_resolve($first);

        $invalid_second = false;
        $null_second    = false;
        $second = self::decode_once($normalized, $invalid_second);
        $second = self::strip_nulls($second, $null_second);
        $second = self::fold_and_resolve($second);

        $has_invalid = $invalid_first || $invalid_second;
        $has_null    = $null_first || $null_second
            || strpos($bounded, "\0") !== false
            || stripos($bounded, '%00') !== false;

        $has_controls = self::has_controls($normalized) || self::has_controls($second);

        $utf8_valid = preg_match('//u', $normalized) === 1 && preg_match('//u', $second) === 1;

        return new RequestPath(
            $bounded,
            $normalized,
            $second,
            true,
            $had_encoded,
            $has_invalid,
            $has_null,
            $has_controls,
            $was_truncated,
            $utf8_valid
        );
    }

    /**
     * Single percent-decode pass. Valid %XX becomes its byte;
     * anything else (lone %, short tail, non-hex) is preserved
     * literally and reported via $had_invalid.
     */
    private static function decode_once(string $input, bool &$had_invalid): string
    {
        $had_invalid = false;

        $output = preg_replace_callback(
            '/%(..?)/s',
            static function (array $matches) use (&$had_invalid): string {
                $pair = $matches[1];

                if (strlen($pair) !== 2 || preg_match('/^[0-9A-Fa-f]{2}$/', $pair) !== 1) {
                    $had_invalid = true;

                    return $matches[0];
                }

                return chr((int) hexdec($pair));
            },
            $input
        );

        if (!is_string($output)) {
            $had_invalid = true;

            return $input;
        }

        // A trailing lone '%' never reaches the callback.
        if (substr($input, -1) === '%' && substr($output, -1) === '%') {
            $had_invalid = true;
        }

        return $output;
    }

    /**
     * Remove NUL bytes from an inspection output, reporting removal.
     */
    private static function strip_nulls(string $input, bool &$had_null): string
    {
        $had_null = strpos($input, "\0") !== false;

        if (!$had_null) {
            return $input;
        }

        return str_replace("\0", '', $input);
    }

    /**
     * Fold Windows separators, collapse duplicates, resolve dot
     * segments lexically without ever escaping the virtual root.
     */
    private static function fold_and_resolve(string $input): string
    {
        $folded = str_replace('\\', '/', $input);

        $leading_slash  = substr($folded, 0, 1) === '/';
        $trailing_slash = strlen($folded) > 1 && substr($folded, -1) === '/';
        $segments       = explode('/', $folded);
        $resolved       = [];

        foreach ($segments as $segment) {
            if ($segment === '' || $segment === '.') {
                continue;
            }

            if ($segment === '..') {
                if (!empty($resolved)) {
                    array_pop($resolved);
                }

                continue;
            }

            $resolved[] = $segment;
        }

        $result = implode('/', $resolved);

        if ($leading_slash) {
            $result = '/' . $result;
        }

        if ($result === '') {
            return $leading_slash ? '/' : '';
        }

        // A trailing separator is routing-significant (directory vs
        // resource); preserve it on the inspection view as well.
        if ($trailing_slash && $result !== '/' && substr($result, -1) !== '/') {
            $result .= '/';
        }

        return $result;
    }

    private static function has_controls(string $input): bool
    {
        // Full C0 range plus DEL: decoded %0d/%0a evidence must flag
        // exactly like literal control bytes (§67).
        return preg_match('/[\x00-\x1F\x7F]/', $input) === 1;
    }
}
