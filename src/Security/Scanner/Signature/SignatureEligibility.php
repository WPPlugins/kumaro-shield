<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Signature;

/**
 * Content-scan eligibility and sensitive-path policy (M5.7).
 *
 * Two independent gates, evaluated in a fixed order:
 *
 * 1. SENSITIVE first: basenames that routinely hold secrets
 *    (`wp-config.php`, `.env`) and key material suffixes
 *    (`.pem`, `.key`) are never content-scanned in v1 — reading
 *    credentials merely to hunt patterns fails the M5.1
 *    minimal-handling rule whatever the hypothetical benefit.
 *    Deliberately narrow (exact basenames plus two key
 *    suffixes); no sprawling filename blacklist, and extension
 *    blocking stays safe because these files are not PHP.
 * 2. ELIGIBILITY second: likely-executable script suffixes.
 *    `.php/.phtml/.php3/.php4/.php5/.php7/.php8` (the researched
 *    executable family) plus `.inc` (legacy include files that
 *    execute as PHP when directly requested on misconfigured
 *    hosts, and are plain-text PHP to the byte matcher either
 *    way). `.phar` is excluded: raw-archive scanning is
 *    low-value and extraction stays deferred (M5.1 archive
 *    rule). Extensionless PHP waits for stronger evidence.
 *
 * Both gates are final-suffix, case-insensitive, byte-safe, and
 * regex-free. Zone never decides eligibility here — an eligible
 * `.php` in uploads is reasonable to inspect, and zone context
 * stays the caller's dimension, not this classifier's.
 */
final class SignatureEligibility
{
    /**
     * @var array<string,bool> Lowercase dotted suffix => true.
     */
    private static $eligible = [
        '.php'   => true,
        '.phtml' => true,
        '.php3'  => true,
        '.php4'  => true,
        '.php5'  => true,
        '.php7'  => true,
        '.php8'  => true,
        '.inc'   => true,
    ];

    /**
     * @var array<string,bool> Exact sensitive basenames (lowercase).
     */
    private static $sensitive_basenames = [
        'wp-config.php' => true,
        '.env'          => true,
    ];

    /**
     * @var array<string,bool> Sensitive key-material suffixes.
     */
    private static $sensitive_suffixes = [
        '.pem' => true,
        '.key' => true,
    ];

    public static function is_sensitive(string $relative): bool
    {
        if ($relative === '' || strpos($relative, "\0") !== false) {
            return false;
        }

        $basename = self::basename_of($relative);
        $folded   = strtolower($basename);

        if (isset(self::$sensitive_basenames[$folded])) {
            return true;
        }

        foreach (self::$sensitive_suffixes as $suffix => $ignored) {
            $length = strlen($suffix);

            if (strlen($folded) > $length && substr_compare($folded, $suffix, -$length, $length) === 0) {
                return true;
            }
        }

        return false;
    }

    public static function is_eligible(string $relative): bool
    {
        if ($relative === '' || strpos($relative, "\0") !== false) {
            return false;
        }

        $folded = strtolower(substr($relative, -32));

        foreach (self::$eligible as $suffix => $ignored) {
            $length = strlen($suffix);

            if (strlen($folded) >= $length && substr_compare($folded, $suffix, -$length, $length) === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * Final suffix of a relative path, lowercased with dot (e.g.
     * `.php`), or empty when the name carries no usable dotted
     * suffix. Drives per-signature extension scoping.
     */
    public static function dotted_suffix(string $relative): string
    {
        if ($relative === '' || strpos($relative, "\0") !== false) {
            return '';
        }

        $basename = self::basename_of($relative);
        $position = strrpos($basename, '.');

        if ($position === false || $position === 0) {
            return '';
        }

        $suffix = strtolower(substr($basename, $position));

        if (strlen($suffix) > SignatureDefinition::MAX_EXTENSION_LENGTH) {
            return '';
        }

        return $suffix;
    }

    /**
     * @return array<string,bool>
     */
    public static function eligible_suffixes(): array
    {
        return self::$eligible;
    }

    /**
     * @return string Basename after the last slash (either separator).
     */
    private static function basename_of(string $path): string
    {
        // Either separator: inventory relatives use `/`, but the
        // gate must not misread a hostile backslash name on unix —
        // taking the trailing segment after both keeps the
        // basename-boundary conservative on every platform.
        $flat = str_replace('\\', '/', $path);
        $position = strrpos($flat, '/');

        if ($position === false) {
            return $flat;
        }

        return substr($flat, $position + 1);
    }
}
