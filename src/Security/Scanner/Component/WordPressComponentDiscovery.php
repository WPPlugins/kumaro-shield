<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Component;

use Kumaro\Shield\Security\Scanner\Integrity\IntegrityException;

/**
 * WordPress runtime component discovery adapter (M5.5 foundation).
 *
 * The only production InstalledComponentProvider: it asks the
 * trusted WordPress runtime what is installed — get_plugins(),
 * wp_get_themes(), get_mu_plugins(), _get_dropins() — instead of
 * wandering directories and guessing. Server-known roots
 * (plugin/mu/content directories) arrive via the constructor, so
 * WP_PLUGIN_DIR-style customization is honored without hardcoding;
 * theme locations come straight from WP_Theme (custom theme roots
 * included).
 *
 * Framework seam, not framework-free domain: this is the single
 * file allowed to call the discovery functions (pinned by the
 * structural gate). Every WordPress function is guarded by
 * function_exists, so outside a loaded WordPress runtime the
 * adapter fails closed with IntegrityException instead of
 * fataling — unit tests prove the closed failure plus every pure
 * derivation without WordPress loaded.
 *
 * Read-only and passive: no hooks, no cron, no options writes, no
 * transient reads (update-slug corroboration arrives as plain
 * constructor data from future orchestration, never via live
 * option queries here). Constructing this class performs zero
 * work; nothing runs at plugin boot.
 */
final class WordPressComponentDiscovery implements InstalledComponentProvider
{
    /**
     * Discovery functions this adapter may call (structural pin).
     *
     * @var string[]
     */
    private static $allowed_functions = [
        'get_plugins',
        'wp_get_themes',
        'get_mu_plugins',
        '_get_dropins',
        'is_plugin_active',
        'is_plugin_active_for_network',
        'get_stylesheet',
    ];

    /**
     * @var string Absolute plugin directory (server-known config).
     */
    private $plugin_dir;

    /**
     * @var string Absolute mu-plugin directory (server-known config).
     */
    private $mu_plugin_dir;

    /**
     * @var string Absolute content directory (drop-ins live here).
     */
    private $content_dir;

    /**
     * @var array<string,string> Plugin basename => update-system slug.
     */
    private $plugin_update_slugs;

    /**
     * @var array<string,string> Theme stylesheet => update-system slug.
     */
    private $theme_update_slugs;

    /**
     * @param array<array-key,mixed> $plugin_update_slugs Plugin basename => update-system slug.
     * @param array<array-key,mixed> $theme_update_slugs  Theme stylesheet => update-system slug.
     *
     * @throws IntegrityException On unusable directories.
     */
    public function __construct(
        string $plugin_dir,
        string $mu_plugin_dir,
        string $content_dir,
        array $plugin_update_slugs = [],
        array $theme_update_slugs = []
    ) {
        foreach (['plugin_dir' => $plugin_dir, 'mu_plugin_dir' => $mu_plugin_dir, 'content_dir' => $content_dir] as $name => $dir) {
            if ($dir === '' || strpos($dir, "\0") !== false) {
                throw new IntegrityException('Component discovery directory out of bounds.');
            }
        }

        $this->plugin_dir          = $plugin_dir;
        $this->mu_plugin_dir       = $mu_plugin_dir;
        $this->content_dir         = $content_dir;
        $this->plugin_update_slugs = self::clean_slug_map($plugin_update_slugs);
        $this->theme_update_slugs  = self::clean_slug_map($theme_update_slugs);
    }

    /**
     * @param array<array-key,mixed> $map
     * @return array<string,string>
     *
     * @throws IntegrityException On non-string map entries.
     */
    private static function clean_slug_map(array $map): array
    {
        $clean = [];

        foreach ($map as $entry => $slug) {
            if (!is_string($entry) || !is_string($slug)) {
                throw new IntegrityException('Update slug map must carry strings.');
            }

            $clean[$entry] = $slug;
        }

        return $clean;
    }

    /**
     * @return string[] Exact WordPress function surface of this adapter.
     */
    public static function allowed_functions(): array
    {
        return self::$allowed_functions;
    }

    /**
     * @return DiscoveredComponent[]
     *
     * @throws IntegrityException When the WordPress plugin API is unavailable.
     */
    public function plugins(): array
    {
        if (!function_exists('get_plugins')) {
            throw new IntegrityException('WordPress plugin inventory is unavailable.');
        }

        $found = [];

        foreach (get_plugins() as $basename => $data) {
            if (!is_string($basename) || $basename === '') {
                continue;
            }

            $component = self::describe_plugin($basename, $data, $this->plugin_dir, $this->plugin_update_slugs);

            if ($component !== null) {
                $found[] = $component;
            }
        }

        return $found;
    }

    /**
     * @return DiscoveredComponent[]
     *
     * @throws IntegrityException When the WordPress theme API is unavailable.
     */
    public function themes(): array
    {
        if (!function_exists('wp_get_themes')) {
            throw new IntegrityException('WordPress theme inventory is unavailable.');
        }

        $found = [];

        foreach (wp_get_themes() as $stylesheet => $theme) {
            if (!is_string($stylesheet) || $stylesheet === '') {
                continue;
            }

            $component = self::describe_theme_record(
                $stylesheet,
                $theme->get_stylesheet_directory(),
                $theme->get_template(),
                $theme->get('Version'),
                $this->theme_update_slugs,
                self::theme_is_active($stylesheet)
            );

            if ($component !== null) {
                $found[] = $component;
            }
        }

        return $found;
    }

    /**
     * @return DiscoveredComponent[]
     *
     * @throws IntegrityException When the WordPress mu-plugin API is unavailable.
     */
    public function mu_plugins(): array
    {
        if (!function_exists('get_mu_plugins')) {
            throw new IntegrityException('WordPress mu-plugin inventory is unavailable.');
        }

        $found = [];

        foreach (get_mu_plugins() as $file => $data) {
            if (!is_string($file) || $file === '') {
                continue;
            }

            $component = self::describe_mu_plugin($file, $data, $this->mu_plugin_dir);

            if ($component !== null) {
                $found[] = $component;
            }
        }

        return $found;
    }

    /**
     * @return DiscoveredComponent[]
     *
     * @throws IntegrityException When the WordPress drop-in API is unavailable.
     */
    public function drop_ins(): array
    {
        if (!function_exists('_get_dropins')) {
            throw new IntegrityException('WordPress drop-in inventory is unavailable.');
        }

        $found = [];

        foreach (_get_dropins() as $file => $data) {
            if (!is_string($file) || $file === '') {
                continue;
            }

            $component = self::describe_drop_in($file, $this->content_dir);

            if ($component !== null) {
                $found[] = $component;
            }
        }

        return $found;
    }

    /**
     * Describe one regular plugin from its basename and parsed
     * headers (pure: unit-tested without WordPress loaded).
     *
     * @param array<array-key,mixed> $data Parsed header data.
     * @param array<string,string>   $update_slugs Basename => update-system slug.
     */
    public static function describe_plugin(
        string $basename,
        array $data,
        string $plugin_dir,
        array $update_slugs = []
    ): ?DiscoveredComponent {
        if ($basename === '' || strpos($basename, "\0") !== false || strpos($basename, '..') !== false) {
            return null;
        }

        $directory = dirname(str_replace('\\', '/', $basename));

        if ($directory === '.' || $directory === '/') {
            $scope     = DiscoveredComponent::SCOPE_FILE;
            $candidate = preg_replace('/\.php$/i', '', basename($basename));

            if (!is_string($candidate)) {
                return null;
            }
        } else {
            if (strpos($directory, '/') !== false) {
                return null;
            }

            $scope     = DiscoveredComponent::SCOPE_DIRECTORY;
            $candidate = $directory;
        }

        if ($candidate === '') {
            return null;
        }

        $update_slug = array_key_exists($basename, $update_slugs) ? $update_slugs[$basename] : null;

        list($slug, $source) = self::resolve_slug($candidate, $update_slug);

        $version = self::normalize_header_version(isset($data['Version']) ? $data['Version'] : '');

        try {
            $identity = ComponentIdentity::create(
                ComponentType::PLUGIN,
                $slug,
                $version,
                $basename,
                $source
            );
        } catch (\InvalidArgumentException $exception) {
            return null;
        }

        $location = rtrim($plugin_dir, '/') . '/' . ($scope === DiscoveredComponent::SCOPE_FILE ? $basename : $directory);

        try {
            return DiscoveredComponent::create(
                $identity,
                $location,
                $scope,
                self::plugin_is_active($basename),
                is_string($update_slug) ? $update_slug : null
            );
        } catch (\InvalidArgumentException $exception) {
            return null;
        }
    }

    /**
     * Corroborate a directory-derived slug against update metadata
     * (pure: unit-tested).
     *
     * The directory name is the lookup convention; update metadata
     * corroborates it. A contradiction means the install entry no
     * longer names what the updater thinks it names — substituting
     * either side silently would be guessing, so the identity goes
     * UNCERTAIN and no remote reference is addressed.
     *
     * @return array{0:string,1:string} Slug label plus SLUG_* source.
     */
    public static function resolve_slug(string $candidate, ?string $update_slug): array
    {
        if ($update_slug !== null && $update_slug !== $candidate) {
            return ['', ComponentIdentity::SLUG_UNCERTAIN];
        }

        if (!ComponentIdentity::is_valid_slug($candidate)) {
            return ['', ComponentIdentity::SLUG_UNCERTAIN];
        }

        if ($update_slug !== null) {
            return [$candidate, ComponentIdentity::SLUG_FROM_UPDATE_METADATA];
        }

        return [$candidate, ComponentIdentity::SLUG_FROM_DIRECTORY];
    }

    /**
     * Normalize a free-text header version to a reference-bindable
     * value or empty (pure: unit-tested). Garbage never reaches a
     * URL: it degrades to unknown, which cannot bind a reference.
     *
     * @param mixed $raw
     */
    public static function normalize_header_version($raw): string
    {
        if (!is_string($raw)) {
            return '';
        }

        $trimmed = trim($raw);

        if ($trimmed === '' || !ComponentIdentity::is_valid_version($trimmed)) {
            return '';
        }

        return $trimmed;
    }

    private static function plugin_is_active(string $basename): bool
    {
        if (function_exists('is_plugin_active') && is_plugin_active($basename)) {
            return true;
        }

        return function_exists('is_plugin_active_for_network') && is_plugin_active_for_network($basename);
    }

    /**
     * Describe one theme from trusted WP_Theme scalars (pure:
     * unit-tested without WordPress loaded). The WP_Theme method
     * calls stay at the themes() boundary, where the stub-typed
     * WP_Theme contract governs; this function only shapes
     * already-read strings, so one odd record can never break
     * enumeration of the rest.
     *
     * @param mixed $template Raw template name as reported.
     * @param mixed $version  Raw version header as reported.
     * @param array<string,string> $update_slugs Stylesheet => update-system slug.
     */
    public static function describe_theme_record(
        string $stylesheet,
        string $directory,
        $template,
        $version,
        array $update_slugs = [],
        bool $active = false
    ): ?DiscoveredComponent {
        if ($stylesheet === '' || $directory === '') {
            return null;
        }

        $type = (is_string($template) && $template !== '' && $template !== $stylesheet)
            ? ComponentType::CHILD_THEME
            : ComponentType::THEME;

        $update_slug = array_key_exists($stylesheet, $update_slugs) ? $update_slugs[$stylesheet] : null;

        list($slug, $source) = self::resolve_slug($stylesheet, $update_slug);

        $normalized = self::normalize_header_version($version);

        try {
            $identity = ComponentIdentity::create($type, $slug, $normalized, $stylesheet, $source);
        } catch (\InvalidArgumentException $exception) {
            return null;
        }

        try {
            return DiscoveredComponent::create(
                $identity,
                $directory,
                DiscoveredComponent::SCOPE_DIRECTORY,
                $active,
                $update_slug
            );
        } catch (\InvalidArgumentException $exception) {
            return null;
        }
    }

    private static function theme_is_active(string $stylesheet): bool
    {
        if (!function_exists('get_stylesheet')) {
            return false;
        }

        return get_stylesheet() === $stylesheet;
    }

    /**
     * Describe one mu-plugin (pure: unit-tested without WordPress).
     *
     * Mu-plugins have no repository identity by default: the slug
     * follows directory convention for display only, and the
     * reference layer still answers UNSUPPORTED for the kind — an
     * unchanged mu-plugin file is never called trusted for merely
     * being observed.
     *
     * @param array<array-key,mixed> $data
     */
    public static function describe_mu_plugin(string $file, array $data, string $mu_dir): ?DiscoveredComponent
    {
        if ($file === '' || strpos($file, "\0") !== false || strpos($file, '..') !== false) {
            return null;
        }

        $flat      = str_replace('\\', '/', $file);
        $directory = dirname($flat);

        if ($directory === '.' || $directory === '/') {
            $scope     = DiscoveredComponent::SCOPE_FILE;
            $candidate = preg_replace('/\.php$/i', '', basename($flat));

            if (!is_string($candidate)) {
                return null;
            }
        } else {
            if (strpos($directory, '/') !== false) {
                return null;
            }

            $scope     = DiscoveredComponent::SCOPE_DIRECTORY;
            $candidate = $directory;
        }

        if ($candidate === '' || !ComponentIdentity::is_valid_slug($candidate)) {
            $slug   = '';
            $source = ComponentIdentity::SLUG_UNCERTAIN;
        } else {
            $slug   = $candidate;
            $source = ComponentIdentity::SLUG_FROM_DIRECTORY;
        }

        $version = self::normalize_header_version(isset($data['Version']) ? $data['Version'] : '');

        try {
            $identity = ComponentIdentity::create(ComponentType::MU_PLUGIN, $slug, $version, $file, $source);
        } catch (\InvalidArgumentException $exception) {
            return null;
        }

        // Mu-plugins execute whenever present: active is loader
        // semantics, not a trust claim.
        $location = $scope === DiscoveredComponent::SCOPE_FILE
            ? rtrim($mu_dir, '/') . '/' . $file
            : rtrim($mu_dir, '/') . '/' . $directory;

        try {
            return DiscoveredComponent::create(
                $identity,
                $location,
                $scope,
                true,
                null
            );
        } catch (\InvalidArgumentException $exception) {
            return null;
        }
    }

    /**
     * Describe one drop-in (pure: unit-tested without WordPress).
     *
     * Drop-ins (object-cache.php, db.php, …) are host- or
     * plugin-managed single files with no package identity: slug
     * and version stay unknown, so no upstream reference can ever
     * bind — and no "modified plugin" claim can be built from one.
     */
    public static function describe_drop_in(string $file, string $content_dir): ?DiscoveredComponent
    {
        if ($file === ''
            || strpos($file, "\0") !== false
            || strpos($file, '/') !== false
            || strpos($file, '\\') !== false
            || strpos($file, '..') !== false) {
            return null;
        }

        try {
            $identity = ComponentIdentity::create(
                ComponentType::DROP_IN,
                '',
                '',
                $file,
                ComponentIdentity::SLUG_UNCERTAIN
            );
        } catch (\InvalidArgumentException $exception) {
            return null;
        }

        try {
            return DiscoveredComponent::create(
                $identity,
                rtrim($content_dir, '/') . '/' . $file,
                DiscoveredComponent::SCOPE_FILE,
                true,
                null
            );
        } catch (\InvalidArgumentException $exception) {
            return null;
        }
    }
}
