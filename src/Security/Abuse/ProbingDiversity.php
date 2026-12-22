<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

use Kumaro\Shield\Security\Firewall\RouteClass;

/**
 * Privacy-safe route-diversity encoding (M7.5).
 *
 * Exact unique-route diversity would require remembering
 * which routes were seen — a path history M7 must never
 * keep (no raw paths, no path-hash histories, no bloom
 * structures without a proof this milestone does not
 * attempt). The conservative approximation: one bit per
 * closed route family (ten M6 families fit ten bits) packed
 * into the existing ROUTE_DIVERSITY counter value, updated
 * only through compare-and-swap, never through saturating
 * increments (addition would corrupt bit semantics — the
 * orchestration layer owns this discipline, asserted by
 * tests counting its store calls).
 *
 * Diversity is therefore family-level popcount: coarse by
 * design. Single-family enumeration (ten thousand REST
 * probes) is invisible to this dimension and must be caught
 * by missing/frequency corroboration instead — a documented
 * false negative (§88), accepted to avoid unsafe storage.
 * NAT roommates inflate popcount together; bands and
 * confidence account for that ambiguity rather than
 * pretending to resolve it.
 */
final class ProbingDiversity
{
    /**
     * All ten family bits set (popcount ceiling).
     */
    public const FULL_BITMAP = 1023;

    private function __construct()
    {
    }

    /**
     * Bit position for a route family: index in the closed
     * M6 vocabulary order. Unknown coerces to OTHER first, so
     * novel routes stay representable without persisting them.
     */
    public static function family_bit(string $route_family): int
    {
        $ordered = RouteClass::all();
        $index   = array_search(RouteClass::coerce($route_family), $ordered, true);

        if (!is_int($index)) {
            $index = array_search(RouteClass::OTHER, $ordered, true);
        }

        return 1 << (int) $index;
    }

    public static function add_family(int $bitmap, string $route_family): int
    {
        return ($bitmap | self::family_bit($route_family)) & self::FULL_BITMAP;
    }

    /**
     * Distinct families observed (0..10). Pure integer math,
     * no lookup tables, no history.
     */
    public static function popcount(int $bitmap): int
    {
        $bitmap = $bitmap & self::FULL_BITMAP;
        $count  = 0;

        while ($bitmap > 0) {
            $count += $bitmap & 1;
            $bitmap = $bitmap >> 1;
        }

        return $count;
    }

    public static function is_valid_bitmap(int $bitmap): bool
    {
        return $bitmap >= 0 && $bitmap <= self::FULL_BITMAP;
    }

    /**
     * The single family present, or null unless popcount is
     * exactly one. Lets assessors attribute context exactly
     * for homogeneous windows instead of guessing from the
     * current request.
     */
    public static function sole_family(int $bitmap): ?string
    {
        if (self::popcount($bitmap) !== 1) {
            return null;
        }

        foreach (RouteClass::all() as $family) {
            if (($bitmap & self::family_bit($family)) !== 0) {
                return $family;
            }
        }

        return null;
    }
}
