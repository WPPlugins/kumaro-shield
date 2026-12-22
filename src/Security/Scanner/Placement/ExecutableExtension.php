<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Placement;

/**
 * Deterministic executable-extension classifier (M5.6 foundation).
 *
 * Pure suffix mechanics over the final extension — no regex (no
 * ReDoS surface by construction), no content, no MIME sniffing,
 * no filesystem. Only the trailing suffix decides: `image.jpg.php`
 * is PHP-shaped, `file.php.jpg` is not (final-suffix semantics —
 * a residual legacy-Apache `mod_mime` multi-extension caveat is
 * documented at the rule, not re-decided here).
 *
 * Researched set (M5.6 §E):
 * - `.php`: the standard server-executed suffix. Always mapped
 *   where PHP runs.
 * - `.phtml`: historically and commonly PHP-mapped (Apache
 *   `AddType application/x-httpd-php .php .phtml`; Debian default
 *   `FilesMatch ".+\.ph(p[345]?|t|tml)$"`).
 * - `.php3/.php4/.php5/.php7/.php8`: legacy family mappings that
 *   persist on older/shared hosts — the exact suffixes upload
 *   filters are taught to block because servers still execute
 *   them somewhere.
 * - `.phar`: archive-capable PHP format whose stub executes only
 *   when the server explicitly maps `.phar` to PHP (Debian/Fedora
 *   opt-in patches; unmapped by default). Kept separate so its
 *   mapping-dependent executability never borrows `.php`
 *   certainty.
 *
 * Deliberately excluded: `.cgi/.pl/.py/.sh/.exe/.dll` (no
 * WordPress-specific hosting evidence for v1), `.js/.html`
 * (client-side, not server-executed), `.htaccess`/`web.config`
 * (server-control files, not PHP — a future hardening detector
 * owns them).
 *
 * Matching is case-insensitive (Apache `AddType` extensions are
 * case-insensitive, and Windows filesystems fold case) and works
 * on any bounded path tail in O(1) time — long or hostile names
 * cannot blow it up.
 */
final class ExecutableExtension
{
    public const CLASS_STANDARD = 'php_standard';
    public const CLASS_TEMPLATE = 'php_template';
    public const CLASS_LEGACY   = 'php_legacy';
    public const CLASS_ARCHIVE  = 'php_archive';

    public const MAX_TAIL_BYTES = 64;

    /**
     * Suffix (with dot, lowercase) => extension class. Full-suffix
     * match only — `.php` never matches inside `.phps`.
     *
     * @var array<string,string>
     */
    private static $suffix_classes = [
        '.php'   => self::CLASS_STANDARD,
        '.phtml' => self::CLASS_TEMPLATE,
        '.php3'  => self::CLASS_LEGACY,
        '.php4'  => self::CLASS_LEGACY,
        '.php5'  => self::CLASS_LEGACY,
        '.php7'  => self::CLASS_LEGACY,
        '.php8'  => self::CLASS_LEGACY,
        '.phar'  => self::CLASS_ARCHIVE,
    ];

    /**
     * Classify the final extension of a bounded relative path, or
     * null when it is not an executable-style suffix.
     *
     * @return array{extension:string,class:string}|null Lowercase
     *   suffix plus its class.
     */
    public static function classify(string $relative): ?array
    {
        if ($relative === '' || strpos($relative, "\0") !== false) {
            return null;
        }

        $tail = strtolower(substr($relative, -self::MAX_TAIL_BYTES));

        foreach (self::$suffix_classes as $suffix => $class) {
            $length = strlen($suffix);

            if (strlen($tail) < $length) {
                continue;
            }

            if (substr_compare($tail, $suffix, -$length, $length) === 0) {
                return ['extension' => $suffix, 'class' => $class];
            }
        }

        return null;
    }

    /**
     * @return array<string,string> Suffix => class (research record).
     */
    public static function suffix_classes(): array
    {
        return self::$suffix_classes;
    }
}
