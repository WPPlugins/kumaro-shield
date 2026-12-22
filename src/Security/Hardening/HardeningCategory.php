<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening;

/**
 * Bounded hardening-control taxonomy (M4.1 detection foundation).
 *
 * Five categories cover the initial control set; they exist for
 * organization and future UI grouping only. No discovery, no
 * reflection, no dynamic registration — controls reference one of
 * these constants explicitly at construction time.
 */
final class HardeningCategory
{
    public const WORDPRESS_CORE        = 'wordpress_core';
    public const AUTHENTICATION        = 'authentication';
    public const FILESYSTEM            = 'filesystem';
    public const APPLICATION           = 'application';
    public const INFORMATION_EXPOSURE  = 'information_exposure';

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::WORDPRESS_CORE,
            self::AUTHENTICATION,
            self::FILESYSTEM,
            self::APPLICATION,
            self::INFORMATION_EXPOSURE,
        ];
    }

    public static function is_valid(string $category): bool
    {
        return in_array($category, self::all(), true);
    }

    private function __construct()
    {
    }
}
