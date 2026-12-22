<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Component;

/**
 * Installed component kinds (M5.5 foundation).
 *
 * Exactly the WordPress installable surface: regular plugins and
 * themes (including child themes, which are separate components
 * with their own identity — never verified against the parent
 * reference), plus must-use plugins and drop-ins, which have no
 * repository or update semantics of their own.
 *
 * Deliberately no CORE_BUNDLED_PLUGIN / CORE_BUNDLED_THEME kinds:
 * files shipped inside the WordPress release archive (hello.php,
 * bundled default themes) are verified solely as core-manifest
 * members with core provenance by M5.4 — never presented as
 * general plugin or theme verification, which M5.5 owns. Adding
 * bundled kinds would split one filesystem fact across two
 * authorities; the component kind stays PLUGIN or THEME and the
 * reference outcome says whether an upstream component reference
 * exists for it.
 */
final class ComponentType
{
    public const PLUGIN    = 'plugin';
    public const THEME     = 'theme';
    public const CHILD_THEME = 'child_theme';
    public const MU_PLUGIN = 'mu_plugin';
    public const DROP_IN   = 'drop_in';

    /**
     * @throws \InvalidArgumentException On unknown kinds.
     */
    public static function assert_valid(string $type): void
    {
        if ($type !== self::PLUGIN
            && $type !== self::THEME
            && $type !== self::CHILD_THEME
            && $type !== self::MU_PLUGIN
            && $type !== self::DROP_IN) {
            throw new \InvalidArgumentException('Invalid component type.');
        }
    }

    /**
     * Whether WordPress.org can plausibly host a checksum reference
     * for the kind at all (endpoint existence, not per-component
     * availability: plugins have one, themes/mu-plugins/drop-ins do
     * not — OBSERVED/DOCUMENTED M5.5 research).
     */
    public static function has_wordpress_org_endpoint(string $type): bool
    {
        self::assert_valid($type);

        return $type === self::PLUGIN;
    }
}
