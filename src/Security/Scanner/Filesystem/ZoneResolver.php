<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Filesystem;

/**
 * Deterministic zone resolver (M5.2 foundation).
 *
 * Inputs are server-known composition paths (ABSPATH-derived layout),
 * never arbitrary request paths. Precedence is specific-to-general and
 * pinned by tests, so overlapping areas (e.g. `wp-content/plugins/*`
 * beneath `wp-content`) always resolve the same way. All prefix
 * matches are segment-aware (`uploads-evil` never matches `uploads`).
 *
 * Malformed input degrades to CUSTOM — zone is classification, not
 * authority, so it must never abort a scan.
 */
final class ZoneResolver
{
    /**
     * @var string
     */
    private $flavor;

    /**
     * @var string|null
     */
    private $uploads;

    /**
     * @var string|null
     */
    private $plugins;

    /**
     * @var string|null
     */
    private $mu_plugins;

    /**
     * @var string|null
     */
    private $languages;

    /**
     * @var string|null
     */
    private $content;

    /**
     * @var string[]
     */
    private $theme_roots;

    /**
     * @var string[]
     */
    private $caches;

    /**
     * @var string[]
     */
    private $backups;

    /**
     * Top-level WordPress core files (stable set; anything else at the
     * root falls to ROOT so future placement analysis notices it).
     *
     * @var string[]
     */
    private const CORE_ROOT_FILES = [
        'index.php',
        'license.txt',
        'readme.html',
        'wp-activate.php',
        'wp-blog-header.php',
        'wp-comments-post.php',
        'wp-config-sample.php',
        'wp-cron.php',
        'wp-links-opml.php',
        'wp-load.php',
        'wp-login.php',
        'wp-mail.php',
        'wp-settings.php',
        'wp-signup.php',
        'wp-trackback.php',
        'xmlrpc.php',
    ];

    /**
     * @param array<string,mixed> $config Optional overrides:
     *   content, plugins, mu_plugins, uploads, languages (relative
     *   paths, null disables the zone) and theme_roots, caches,
     *   backups (relative path lists).
     */
    public function __construct(ScanRoot $root, array $config = [])
    {
        $this->flavor     = $root->flavor();
        $this->content    = self::optional_prefix($config, 'content', 'wp-content');
        $this->plugins    = self::optional_prefix($config, 'plugins', 'wp-content/plugins');
        $this->mu_plugins = self::optional_prefix($config, 'mu_plugins', 'wp-content/mu-plugins');
        $this->uploads    = self::optional_prefix($config, 'uploads', 'wp-content/uploads');
        $this->languages  = self::optional_prefix($config, 'languages', 'wp-content/languages');

        $this->theme_roots = self::prefix_list($config, 'theme_roots', ['wp-content/themes']);
        $this->caches      = self::prefix_list($config, 'caches', ['wp-content/cache']);
        $this->backups     = self::prefix_list($config, 'backups', []);
    }

    /**
     * Standard single-site layout; Bedrock-style installs override
     * `content` and friends explicitly at composition time.
     *
     * @param array<string,mixed> $overrides
     */
    public static function with_wordpress_defaults(ScanRoot $root, array $overrides = []): self
    {
        return new self($root, $overrides);
    }

    /**
     * Resolve exactly one zone for a normalized root-relative path.
     */
    public function resolve(string $relative): string
    {
        if ($relative === '' || strpos($relative, "\0") !== false) {
            return ScanZone::CUSTOM;
        }

        if ($this->uploads !== null && self::under($relative, $this->uploads, $this->flavor)) {
            return ScanZone::UPLOADS;
        }

        if ($this->plugins !== null && self::under($relative, $this->plugins, $this->flavor)) {
            return ScanZone::PLUGINS;
        }

        if ($this->mu_plugins !== null && self::under($relative, $this->mu_plugins, $this->flavor)) {
            return ScanZone::MU_PLUGINS;
        }

        foreach ($this->theme_roots as $theme_root) {
            if (self::under($relative, $theme_root, $this->flavor)) {
                return ScanZone::THEMES;
            }
        }

        if ($this->languages !== null && self::under($relative, $this->languages, $this->flavor)) {
            return ScanZone::LANGUAGES;
        }

        foreach ($this->caches as $cache) {
            if (self::under($relative, $cache, $this->flavor)) {
                return ScanZone::CACHE;
            }
        }

        foreach ($this->backups as $backup) {
            if (self::under($relative, $backup, $this->flavor)) {
                return ScanZone::BACKUP;
            }
        }

        if (self::has_vendor_segment($relative, $this->flavor)) {
            return ScanZone::VENDOR;
        }

        if (self::under($relative, 'wp-admin', $this->flavor)
            || self::under($relative, 'wp-includes', $this->flavor)) {
            return ScanZone::CORE;
        }

        if (strpos($relative, '/') === false && $this->is_core_root_file($relative)) {
            return ScanZone::CORE;
        }

        // Single-level PHP files directly under wp-content are
        // drop-ins (object-cache.php, db.php, ...). The ubiquitous
        // `index.php` silence stubs are excluded — they are not
        // drop-ins. Anything deeper without a better zone is custom.
        if ($this->content !== null
            && self::direct_child_file($relative, $this->content, $this->flavor, 'php')
            && !$this->is_silence_stub($relative)) {
            return ScanZone::DROP_INS;
        }

        if (strpos($relative, '/') === false) {
            return ScanZone::ROOT;
        }

        return ScanZone::CUSTOM;
    }

    private function is_core_root_file(string $basename): bool
    {
        $name = $this->flavor === PathNormalizer::FLAVOR_WINDOWS ? strtolower($basename) : $basename;

        return in_array($name, self::CORE_ROOT_FILES, true);
    }

    /**
     * Root-relative subtree roots a zone scan may traverse (M5.3).
     *
     * Multi-root zones (several theme/cache/backup roots) work
     * because the run cursor carries a seed index across them in
     * order. Scattered zones (CORE files, ROOT files, DROP_INS
     * singles, VENDOR segments, CUSTOM remainder) are not subtrees
     * at all. Unresolvable zones return [] so the runner fails
     * closed with SCOPE_UNAVAILABLE instead of running a scope it
     * cannot define.
     *
     * @return string[] Non-empty root-relative directory paths.
     */
    public function roots_for_zone(string $zone): array
    {
        if ($zone === ScanZone::PLUGINS) {
            return $this->plugins === null ? [] : [$this->plugins];
        }

        if ($zone === ScanZone::MU_PLUGINS) {
            return $this->mu_plugins === null ? [] : [$this->mu_plugins];
        }

        if ($zone === ScanZone::UPLOADS) {
            return $this->uploads === null ? [] : [$this->uploads];
        }

        if ($zone === ScanZone::LANGUAGES) {
            return $this->languages === null ? [] : [$this->languages];
        }

        if ($zone === ScanZone::THEMES) {
            return $this->theme_roots;
        }

        if ($zone === ScanZone::CACHE) {
            return $this->caches;
        }

        if ($zone === ScanZone::BACKUP) {
            return $this->backups;
        }

        return [];
    }

    private function is_silence_stub(string $relative): bool
    {
        $position = strrpos($relative, '/');
        $base     = $position === false ? $relative : substr($relative, $position + 1);

        $name = $this->flavor === PathNormalizer::FLAVOR_WINDOWS ? strtolower($base) : $base;

        return $name === 'index.php';
    }

    private static function under(string $relative, string $prefix, string $flavor): bool
    {
        if ($flavor === PathNormalizer::FLAVOR_WINDOWS) {
            $relative = strtolower($relative);
            $prefix   = strtolower($prefix);
        }

        return $relative === $prefix || strpos($relative, $prefix . '/') === 0;
    }

    private static function direct_child_file(string $relative, string $parent, string $flavor, string $extension): bool
    {
        $parented = $flavor === PathNormalizer::FLAVOR_WINDOWS
            ? strtolower($parent) . '/'
            : $parent . '/';

        $candidate = $flavor === PathNormalizer::FLAVOR_WINDOWS ? strtolower($relative) : $relative;

        if (strpos($candidate, $parented) !== 0) {
            return false;
        }

        $child = substr($candidate, strlen($parented));

        if (strpos($child, '/') !== false) {
            return false;
        }

        return substr($child, -(strlen($extension) + 1)) === '.' . $extension;
    }

    private static function has_vendor_segment(string $relative, string $flavor): bool
    {
        $segments = explode('/', $relative);

        foreach ($segments as $segment) {
            $name = $flavor === PathNormalizer::FLAVOR_WINDOWS ? strtolower($segment) : $segment;

            if ($name === 'vendor' || $name === 'node_modules' || $name === '.git') {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string,mixed> $config
     */
    private static function optional_prefix(array $config, string $key, string $default): ?string
    {
        if (!array_key_exists($key, $config)) {
            return $default;
        }

        $value = $config[$key];

        if ($value === null) {
            return null;
        }

        if (!is_string($value) || $value === '') {
            return null;
        }

        return trim(str_replace('\\', '/', $value), '/');
    }

    /**
     * @param array<string,mixed> $config
     * @param string[] $default
     * @return string[]
     */
    private static function prefix_list(array $config, string $key, array $default): array
    {
        if (!array_key_exists($key, $config)) {
            return $default;
        }

        $value = $config[$key];

        if (!is_array($value)) {
            return [];
        }

        $clean = [];

        foreach ($value as $entry) {
            if (!is_string($entry) || $entry === '') {
                continue;
            }

            $normalized = trim(str_replace('\\', '/', $entry), '/');

            if ($normalized !== '') {
                $clean[] = $normalized;
            }
        }

        return $clean;
    }
}
