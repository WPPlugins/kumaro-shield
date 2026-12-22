<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Filesystem;

/**
 * Scan-zone vocabulary (M5.2 foundation).
 *
 * Intentionally a final class of string constants — not a PHP 8.1
 * native enum — so production stays PHP 7.4 compatible. Every
 * inventory entry carries exactly one zone; zones are never treated
 * as homogeneous (core gets checksums later, uploads get placement
 * analysis, caches get bounded treatment).
 */
final class ScanZone
{
    public const CORE      = 'CORE';
    public const PLUGINS   = 'PLUGINS';
    public const THEMES    = 'THEMES';
    public const MU_PLUGINS = 'MU_PLUGINS';
    public const DROP_INS  = 'DROP_INS';
    public const UPLOADS   = 'UPLOADS';
    public const LANGUAGES = 'LANGUAGES';
    public const ROOT      = 'ROOT';
    public const CACHE     = 'CACHE';
    public const BACKUP    = 'BACKUP';
    public const VENDOR    = 'VENDOR';
    public const CUSTOM    = 'CUSTOM';

    /**
     * @return string[]
     */
    public static function all(): array
    {
        return [
            self::CORE,
            self::PLUGINS,
            self::THEMES,
            self::MU_PLUGINS,
            self::DROP_INS,
            self::UPLOADS,
            self::LANGUAGES,
            self::ROOT,
            self::CACHE,
            self::BACKUP,
            self::VENDOR,
            self::CUSTOM,
        ];
    }

    public static function is_valid(string $zone): bool
    {
        return in_array($zone, self::all(), true);
    }

    /**
     * @throws \InvalidArgumentException When the zone is unknown.
     */
    public static function assert_valid(string $zone): void
    {
        if (!self::is_valid($zone)) {
            throw new \InvalidArgumentException('Unknown scan zone "' . $zone . '".'); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }
    }
}
