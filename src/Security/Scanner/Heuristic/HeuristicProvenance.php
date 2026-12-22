<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Heuristic;

/**
 * Heuristic provenance vocabulary (M5.8 foundation).
 *
 * Only KUMARO_BUILTIN is admitted in v1: builtin heuristics ship
 * with the plugin release, so the heuristic set version is the
 * Kumaro Shield release itself and every threshold is auditable
 * in this repository. TRUSTED_EXTERNAL and ADMIN_CUSTOM are
 * reserved vocabulary for explicitly deferred milestones; the
 * registry rejects them rather than storing promises it cannot
 * verify. UNKNOWN is never a lawful provenance for a stored
 * heuristic.
 */
final class HeuristicProvenance
{
    public const KUMARO_BUILTIN   = 'kumaro_builtin';
    public const TRUSTED_EXTERNAL = 'trusted_external';
    public const ADMIN_CUSTOM     = 'admin_custom';
    public const UNKNOWN          = 'unknown';

    /**
     * @throws \InvalidArgumentException On unknown provenance.
     */
    public static function assert_valid(string $provenance): void
    {
        if ($provenance !== self::KUMARO_BUILTIN
            && $provenance !== self::TRUSTED_EXTERNAL
            && $provenance !== self::ADMIN_CUSTOM
            && $provenance !== self::UNKNOWN) {
            throw new \InvalidArgumentException('Invalid heuristic provenance.');
        }
    }
}
