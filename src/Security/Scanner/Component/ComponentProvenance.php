<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Component;

/**
 * Reference provenance for component integrity (M5.5 foundation).
 *
 * Exactly the M5.1 rank — no new labels: the hello.php-style
 * core-bundled case is covered by the core manifest with core
 * provenance (M5.4), and host-managed drop-ins stay UNKNOWN rather
 * than gaining a label that would imply understanding Kumaro does
 * not have. The order is trust provenance (stronger upstream roots
 * first), never a numeric safety score.
 *
 * WORDPRESS_ORG > PACKAGE_VERIFIED > ADMIN_APPROVED_LOCAL >
 * FIRST_SEEN > UNKNOWN.
 *
 * Permanent invariant: FIRST_SEEN is observation, never trust. A
 * first scan may be observing an already compromised install, so no
 * wording anywhere may present first-seen state as verified,
 * trusted, or otherwise settled.
 */
final class ComponentProvenance
{
    public const WORDPRESS_ORG        = 'wordpress_org';
    public const PACKAGE_VERIFIED     = 'package_verified';
    public const ADMIN_APPROVED_LOCAL = 'admin_approved_local';
    public const FIRST_SEEN           = 'first_seen';
    public const UNKNOWN              = 'unknown';

    /**
     * @throws \InvalidArgumentException On unknown provenance.
     */
    public static function assert_valid(string $provenance): void
    {
        if ($provenance !== self::WORDPRESS_ORG
            && $provenance !== self::PACKAGE_VERIFIED
            && $provenance !== self::ADMIN_APPROVED_LOCAL
            && $provenance !== self::FIRST_SEEN
            && $provenance !== self::UNKNOWN) {
            throw new \InvalidArgumentException('Invalid component provenance.');
        }
    }

    /**
     * Trust rank: higher outranks lower. Provenance order only —
     * never a security score.
     */
    public static function rank(string $provenance): int
    {
        self::assert_valid($provenance);

        if ($provenance === self::WORDPRESS_ORG) {
            return 5;
        }

        if ($provenance === self::PACKAGE_VERIFIED) {
            return 4;
        }

        if ($provenance === self::ADMIN_APPROVED_LOCAL) {
            return 3;
        }

        if ($provenance === self::FIRST_SEEN) {
            return 2;
        }

        return 1;
    }
}
