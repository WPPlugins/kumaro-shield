<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

use Kumaro\Shield\Security\Firewall\RouteClass;

/**
 * Versioned frequency-threshold configuration (M7.4).
 *
 * Internal deterministic constants — never request-controlled,
 * never filters, never options. Thresholds are observation
 * bands, not enforcement limits: crossing one changes an
 * assessment state, and assessment states carry no authority
 * anywhere in M7.4.
 *
 * Calibration philosophy (conservative by design): Kumaro
 * Shield does not know universal WordPress traffic rates, so
 * bands are broad and every band documents its window,
 * meaning, legitimate producers, false-positive risk, and
 * reason for existing (§22 rationale inline below):
 *
 * BURST (300s) base counts, unauthenticated baseline routes
 * (frontend, login, xmlrpc, other):
 * - EXPECTED ≤ 60: heavy human browsing (~1 hit / 5 s) plus
 *   headroom for parallel asset/navigation bursts. Legitimate
 *   producers: readers, navigation preload. FP risk: ~nil.
 *   Exists to define unremarkable.
 * - ELEVATED ≤ 240: aggressive browsing, tabbed preload, or a
 *   small NAT exit piling up. Legitimate producers: power
 *   users, office egress (dozens of users). FP risk: LOW as an
 *   observation (it only asks for corroboration). Exists to
 *   notice concentration early without punishing sharing.
 * - HIGH ≤ 1200: automation-shaped or large-NAT concentration
 *   (~4/s for five minutes). Legitimate producers: big shared
 *   egress, misconfigured pollers, feed readers. FP risk:
 *   MEDIUM as a lone band — which is why lone HIGH never
 *   upgrades without behavior-window corroboration. Exists to
 *   mark "needs a second window before meaning anything".
 * - EXTREME > 1200: sustained machine pace no plausible human
 *   cohort holds for five minutes. FP risk: LOW but nonzero
 *   (flash crowds, migration batches). Exists as the top of
 *   the descriptive scale, still not a verdict.
 *
 * BEHAVIOR (3600s) base counts: EXPECTED ≤ 600, ELEVATED ≤
 * 3000, HIGH ≤ 14400, EXTREME above — same per-minute pace
 * as burst (≈10/60/240 per min), so the two windows agree on
 * what "fast" means and corroboration compares like with
 * like. Legitimate producers: always-on integrations,
 * monitoring, long editing sessions. FP risk mirrors burst.
 *
 * Route context factors (multiplicative, total capped at 10;
 * derived from the trusted M6 route family, never headers):
 * - wp_admin ×3: editors autosave/heartbeat/preview; bursts
 *   are the job, not the anomaly.
 * - rest/ajax ×4: API clients, sync loops, and plugin
 *   polling legitimately sustain volume no human matches.
 * - cron/loopback/webhook ×8: scheduled and
 *   machine-triggered traffic arrives in batches by design.
 *   Favorable context here comes only from trusted route
 *   classification — spoofed headers earn nothing.
 * - authenticated ×2: a logged-in session (editor, shop
 *   manager, API user) has more legitimate reasons to be
 *   chatty. This modifies interpretation only: no bypass,
 *   and privileged actors keep the same bands with their
 *   privileged flag recorded for future lockout guards.
 *
 * Reputation window: deliberately NOT consumed for
 * frequency. Hourly context answers "sustained?"; daily
 * history is M7.7's aggregation job, and dragging it into
 * frequency would smear stale behavior over fresh evidence.
 */
final class FrequencyBands
{
    /**
     * Frequency model version. Band changes must bump this and
     * must never silently reinterpret stored state (state holds
     * counts, never bands, so old rows stay valid — only the
     * lens changes, and the lens version travels on every
     * assessment for auditability).
     */
    public const FREQUENCY_MODEL_VERSION = 1;

    /**
     * Total context-factor ceiling: stacked route × auth
     * factors never exceed this, so no combination drifts
     * into meaningless bands.
     */
    public const MAX_CONTEXT_FACTOR = 10;

    /**
     * Elapsed seconds below which a bucket is "early": counts
     * are real but the sample is thin, so confidence drops and
     * only already-exceeded HIGH bands may report early.
     */
    public const EARLY_BUCKET_SECONDS = 60;

    /**
     * Elapsed fraction (×100) at/above which a bucket counts
     * as well-observed for confidence purposes.
     */
    public const MATURE_BUCKET_PERCENT = 80;

    /**
     * EXTREME starts at this multiple of the HIGH band: an
     * order-of-magnitude gap keeps the top band rare and
     * reviewable instead of a near neighbor of HIGH.
     */
    public const EXTREME_MULTIPLE = 4;

    /**
     * @var array<string,int> Window => base EXPECTED maximum.
     */
    private const EXPECTED_MAX = [
        AbuseWindow::BURST    => 60,
        AbuseWindow::BEHAVIOR => 600,
    ];

    /**
     * @var array<string,int> Window => base ELEVATED maximum.
     */
    private const ELEVATED_MAX = [
        AbuseWindow::BURST    => 240,
        AbuseWindow::BEHAVIOR => 3000,
    ];

    /**
     * @var array<string,int> Window => base HIGH maximum.
     */
    private const HIGH_MAX = [
        AbuseWindow::BURST    => 1200,
        AbuseWindow::BEHAVIOR => 14400,
    ];

    /**
     * @var array<string,int> Route family => context factor.
     */
    private const ROUTE_FACTORS = [
        RouteClass::FRONTEND => 1,
        RouteClass::LOGIN    => 1,
        RouteClass::XMLRPC   => 1,
        RouteClass::OTHER    => 1,
        RouteClass::WP_ADMIN => 3,
        RouteClass::REST     => 4,
        RouteClass::AJAX     => 4,
        RouteClass::CRON     => 8,
        RouteClass::LOOPBACK => 8,
        RouteClass::WEBHOOK  => 8,
    ];

    public const AUTHENTICATED_FACTOR = 2;

    private function __construct()
    {
    }

    /**
     * Combined context factor for a route/authentication pair,
     * capped. Unknown routes coerce to OTHER (factor 1): novel
     * context never earns favorable treatment by default.
     */
    public static function context_factor(string $route_family, bool $authenticated): int
    {
        $route  = RouteClass::coerce($route_family);
        $factor = isset(self::ROUTE_FACTORS[$route]) ? self::ROUTE_FACTORS[$route] : 1;

        if ($authenticated) {
            $factor = $factor * self::AUTHENTICATED_FACTOR;
        }

        return $factor > self::MAX_CONTEXT_FACTOR ? self::MAX_CONTEXT_FACTOR : $factor;
    }

    /**
     * @return array{expected:int,elevated:int,high:int,extreme:int} Band
     *     ceilings for the window/context pair. Counts at or below a
     *     ceiling sit in that band; above high and below extreme is
     *     HIGH; at or above extreme is EXTREME.
     * @throws \InvalidArgumentException On unknown windows.
     */
    public static function bands(string $window, string $route_family, bool $authenticated): array
    {
        if (!isset(self::HIGH_MAX[$window], self::ELEVATED_MAX[$window], self::EXPECTED_MAX[$window])) {
            throw new \InvalidArgumentException('Frequency bands exist for burst/behavior windows only.');
        }

        $factor = self::context_factor($route_family, $authenticated);

        $high    = self::HIGH_MAX[$window] * $factor;
        $extreme = $high * self::EXTREME_MULTIPLE;

        return [
            'expected' => self::EXPECTED_MAX[$window] * $factor,
            'elevated' => self::ELEVATED_MAX[$window] * $factor,
            'high'     => $high,
            'extreme'  => $extreme,
        ];
    }

    /**
     * Window duration in seconds for progress math.
     *
     * @throws \InvalidArgumentException On unknown windows.
     */
    public static function window_seconds(string $window): int
    {
        return AbuseWindow::duration($window);
    }
}
