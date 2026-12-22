<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Coarse authenticated-role classification (M6.2).
 *
 * Full capability arrays are never stored: policy needs only a
 * coarse band. Mapping is deliberately lossy. Role class is
 * context for policy reduction — never a blanket bypass.
 */
final class RoleClass
{
    public const ANONYMOUS           = 'anonymous';
    public const SUBSCRIBER          = 'subscriber';
    public const CONTENT_EDITOR      = 'content_editor';
    public const ADMINISTRATOR       = 'administrator';
    public const OTHER_AUTHENTICATED = 'other_authenticated';

    /**
     * @var array<int,string>
     */
    private const ALL = [
        self::ANONYMOUS,
        self::SUBSCRIBER,
        self::CONTENT_EDITOR,
        self::ADMINISTRATOR,
        self::OTHER_AUTHENTICATED,
    ];

    private function __construct()
    {
    }

    public static function is_valid(string $value): bool
    {
        return in_array($value, self::ALL, true);
    }

    /**
     * Map WordPress role slugs to the coarse band. Unauthenticated
     * callers are always ANONYMOUS regardless of input; unknown
     * slugs for authenticated users become OTHER_AUTHENTICATED.
     *
     * @param array<int,mixed> $roles Untrusted role list.
     */
    public static function from_wordpress_roles(array $roles, bool $authenticated): string
    {
        if (!$authenticated) {
            return self::ANONYMOUS;
        }

        $seen_editor     = false;
        $seen_subscriber = false;
        $seen_admin      = false;

        foreach ($roles as $role) {
            if (!is_string($role)) {
                continue;
            }

            $slug = strtolower(trim($role));

            if ($slug === 'administrator') {
                $seen_admin = true;
            } elseif ($slug === 'editor' || $slug === 'author' || $slug === 'contributor') {
                $seen_editor = true;
            } elseif ($slug === 'subscriber' || $slug === 'customer') {
                $seen_subscriber = true;
            }
        }

        if ($seen_admin) {
            return self::ADMINISTRATOR;
        }

        if ($seen_editor) {
            return self::CONTENT_EDITOR;
        }

        if ($seen_subscriber) {
            return self::SUBSCRIBER;
        }

        return self::OTHER_AUTHENTICATED;
    }
}
