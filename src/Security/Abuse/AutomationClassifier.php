<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

use Kumaro\Shield\Security\Firewall\RouteClass;

/**
 * Pure deterministic automation classifier (M7.6).
 *
 * Decision table, not grading: no weights, no arithmetic
 * over evidence, no opaque thresholds — ranks are ordinal
 * band labels used only for comparisons. Precedence is
 * fixed and auditable:
 *
 * 1. Degraded or empty evidence → INSUFFICIENT_EVIDENCE.
 * 2. ABUSIVE_AUTOMATION: frequency HIGH+ AND probing HIGH+
 *    AND (auth failures OR strong WAF) AND sufficient
 *    completeness AND no trust AND no privilege — the only
 *    path, with single dimensions structurally incapable
 *    of reaching it. Descriptive intelligence only: zero
 *    response authority of any kind.
 * 3. PROBING_AUTOMATION: probing HIGH+ with a second
 *    independent dimension (pace, auth, or WAF).
 * 4. GENERIC_AUTOMATION / LIKELY_HUMAN_OR_INTERACTIVE by
 *    level and route context; single strong dimensions cap
 *    at GENERIC; automation-leaning routes without trust
 *    stay generic; interactive evidence never claims more
 *    than MEDIUM confidence.
 * 5. Trusted-automation overlay: trust converts quiet or
 *    generic evidence to EXPECTED_AUTOMATION but never
 *    erases strong findings — anomalies keep their class
 *    and gain the trust marker as an explicit reason.
 *
 * WAF and auth failures corroborate only in company: alone
 * they resolve to the context default, never to an
 * automation class. NAT ambiguity is recorded, never
 * resolved, whenever anonymous multi-family evidence
 * classifies GENERIC or above.
 */
final class AutomationClassifier
{
    /**
     * @var array<int,string> Routes leaning interactive in
     *     low-evidence decisions (humans live here; so do
     *     some machines, which is why low evidence caps at
     *     generic-or-human, never higher, without dimensions).
     */
    private const INTERACTIVE_ROUTES = [
        RouteClass::FRONTEND,
        RouteClass::WP_ADMIN,
        RouteClass::AJAX,
        RouteClass::LOGIN,
        RouteClass::OTHER,
    ];

    private function __construct()
    {
    }

    public static function classify(AutomationEvidence $evidence): AutomationClassification
    {
        $observation = $evidence->observation();
        $privileged  = $observation->is_privileged();

        if ($evidence->is_degraded()) {
            return AutomationClassification::create(
                AutomationClassification::INSUFFICIENT_EVIDENCE,
                AutomationClassification::CONFIDENCE_LOW,
                [],
                [AbuseSignalReason::DEGRADED_EVIDENCE],
                true,
                $privileged
            );
        }

        $frequency = $evidence->frequency();
        $probing   = $evidence->probing();

        $freq_rank = $frequency === null ? null : $frequency->rank();
        $prob_rank = $probing === null ? null : $probing->rank();

        $auth = $evidence->has_auth_failures();
        $waf  = $evidence->has_strong_waf();

        if ($freq_rank === null && $prob_rank === null && !$auth && !$waf) {
            return AutomationClassification::create(
                AutomationClassification::INSUFFICIENT_EVIDENCE,
                AutomationClassification::CONFIDENCE_LOW,
                [],
                [],
                false,
                $privileged
            );
        }

        $core = self::contributing_core($freq_rank, $prob_rank, $auth, $waf);
        $trust = $evidence->trust();

        $severe_shape = $freq_rank !== null && $freq_rank >= 3
            && $prob_rank !== null && $prob_rank >= 3
            && ($auth || $waf)
            && !$evidence->is_saturated();

        if ($severe_shape && !$trust->is_trusted() && !$privileged) {
            return self::severe_case($evidence, $frequency, $probing, $auth, $waf, $core, $privileged);
        }

        if ($severe_shape && !$trust->is_trusted() && $privileged) {
            return self::probing_result($evidence, $frequency, $probing, $auth, $waf, $core, true, $privileged);
        }

        if ($severe_shape && $trust->is_trusted()) {
            return self::anomaly($evidence, self::severe_case($evidence, $frequency, $probing, $auth, $waf, $core, $privileged), $core);
        }

        $second_dimension = ($freq_rank !== null && $freq_rank >= 2 ? 1 : 0)
            + ($prob_rank !== null && $prob_rank >= 2 ? 1 : 0)
            + ($auth ? 1 : 0)
            + ($waf ? 1 : 0);

        if ($prob_rank !== null && $prob_rank >= 3 && $second_dimension >= 2) {
            $result = self::probing_result($evidence, $frequency, $probing, $auth, $waf, $core, false, $privileged);

            return self::apply_trust($result, $trust, $privileged);
        }

        $base = self::context_default($evidence, $freq_rank, $prob_rank, $auth, $waf, $core, $privileged);

        return self::apply_trust($base, $trust, $privileged);
    }

    /**
     * Core families with band ≥ ELEVATED (assessments) or
     * observed (auth/WAF). Signals never add families: a
     * signal restates its assessment's fact.
     *
     * @return array<int,string>
     */
    private static function contributing_core(?int $freq_rank, ?int $prob_rank, bool $auth, bool $waf): array
    {
        $core = [];

        if ($freq_rank !== null && $freq_rank >= 2) {
            $core[] = EvidenceFamily::FREQUENCY;
        }

        if ($prob_rank !== null && $prob_rank >= 2) {
            $core[] = EvidenceFamily::PROBING;
        }

        if ($auth) {
            $core[] = EvidenceFamily::AUTHENTICATION;
        }

        if ($waf) {
            $core[] = EvidenceFamily::WAF;
        }

        return $core;
    }

    /**
     * @param array<int,string> $core
     */
    private static function severe_case(
        AutomationEvidence $evidence,
        ?FrequencyAssessment $frequency,
        ?ProbingAssessment $probing,
        bool $auth,
        bool $waf,
        array $core,
        bool $privileged
    ): AutomationClassification {
        $reasons = [AbuseSignalReason::MULTI_DIMENSION];

        if ($auth) {
            $reasons[] = AbuseSignalReason::AUTH_CORROBORATION;
        }

        if ($waf) {
            $reasons[] = AbuseSignalReason::WAF_CORROBORATION;
        }

        $families = $core;

        $high_inputs = ($frequency !== null && $frequency->confidence() === FrequencyAssessment::CONFIDENCE_HIGH)
            && ($probing !== null && $probing->confidence() === ProbingAssessment::CONFIDENCE_HIGH);

        return AutomationClassification::create(
            AutomationClassification::ABUSIVE_AUTOMATION,
            $high_inputs ? AutomationClassification::CONFIDENCE_HIGH : AutomationClassification::CONFIDENCE_MEDIUM,
            $families,
            self::finalize_reasons($reasons, $evidence, $core, AutomationClassification::ABUSIVE_AUTOMATION),
            false,
            $privileged
        );
    }

    /**
     * Trusted evidence behaving strongly anomalously keeps its
     * hard-won class and gains the trust marker: expected
     * automation never erases findings, and there is no
     * automatic revocation — only this explicit record for a
     * future milestone to act on.
     *
     * @param array<int,string> $core
     */
    private static function probing_result(
        AutomationEvidence $evidence,
        ?FrequencyAssessment $frequency,
        ?ProbingAssessment $probing,
        bool $auth,
        bool $waf,
        array $core,
        bool $privileged_cap,
        bool $privileged
    ): AutomationClassification {
        $reasons = [AbuseSignalReason::MULTI_DIMENSION];

        if ($auth) {
            $reasons[] = AbuseSignalReason::AUTH_CORROBORATION;
        }

        if ($waf) {
            $reasons[] = AbuseSignalReason::WAF_CORROBORATION;
        }

        if ($privileged_cap) {
            $reasons[] = AbuseSignalReason::PRIVILEGED_CONTEXT;
        }

        $families = $core;

        $strong_inputs = ($probing !== null && $probing->confidence() === ProbingAssessment::CONFIDENCE_HIGH)
            && ($frequency === null || $frequency->confidence() === FrequencyAssessment::CONFIDENCE_HIGH);

        if ($evidence->is_saturated()) {
            $confidence = AutomationClassification::CONFIDENCE_LOW;
        } elseif ($strong_inputs) {
            $confidence = AutomationClassification::CONFIDENCE_HIGH;
        } else {
            $confidence = AutomationClassification::CONFIDENCE_MEDIUM;
        }

        if ($privileged_cap && $confidence === AutomationClassification::CONFIDENCE_HIGH) {
            $confidence = AutomationClassification::CONFIDENCE_MEDIUM;
        }

        return AutomationClassification::create(
            AutomationClassification::PROBING_AUTOMATION,
            $confidence,
            $families,
            self::finalize_reasons($reasons, $evidence, $core, AutomationClassification::PROBING_AUTOMATION),
            false,
            $privileged
        );
    }

    /**
     * @param array<int,string> $core
     */
    /**
     * @param array<int,string> $core
     */
    private static function anomaly(
        AutomationEvidence $evidence,
        AutomationClassification $base,
        array $core
    ): AutomationClassification {
        $reasons = array_merge($base->reasons(), [AbuseSignalReason::EXPECTED_CONTEXT]);
        $families = array_merge($base->families(), [EvidenceFamily::EXPECTED_AUTOMATION]);

        return AutomationClassification::create(
            $base->class(),
            AutomationClassification::CONFIDENCE_MEDIUM,
            $families,
            self::finalize_reasons($reasons, $evidence, $core, $base->class()),
            false,
            $base->is_privileged()
        );
    }

    /**
     * Low-or-single-dimension evidence resolves by route
     * context: interactive shapes read human-leaning,
     * automation shapes read generic. Single strong
     * dimensions cap at GENERIC — EXTREME pace alone,
     * however loud, is one fact, not corroboration.
     *
     * @param array<int,string> $core
     */
    private static function context_default(
        AutomationEvidence $evidence,
        ?int $freq_rank,
        ?int $prob_rank,
        bool $auth,
        bool $waf,
        array $core,
        bool $privileged
    ): AutomationClassification {
        $observation = $evidence->observation();
        $route       = $observation->route_family();

        $interactive = in_array($route, self::INTERACTIVE_ROUTES, true)
            || ($route === RouteClass::REST && $observation->is_authenticated());

        $reasons  = [];
        $families = $core;

        if ($freq_rank !== null && $freq_rank >= 2 && ($prob_rank === null || $prob_rank < 2) && !$auth && !$waf) {
            $reasons[] = AbuseSignalReason::FREQUENCY_ONLY;
        }

        if ($prob_rank !== null && $prob_rank >= 2 && ($freq_rank === null || $freq_rank < 2) && !$auth && !$waf) {
            $reasons[] = AbuseSignalReason::PROBING_ONLY;
        }

        if ($auth && count($core) > 1) {
            $reasons[] = AbuseSignalReason::AUTH_CORROBORATION;
        }

        if ($waf && count($core) > 1) {
            $reasons[] = AbuseSignalReason::WAF_CORROBORATION;
        }

        $elevated = ($freq_rank !== null && $freq_rank >= 2)
            || ($prob_rank !== null && $prob_rank >= 2)
            || $auth
            || $waf;

        if (!$elevated) {
            $families[] = EvidenceFamily::CONTEXT;

            if ($interactive) {
                $reasons[] = AbuseSignalReason::INTERACTIVE_CONTEXT;

                return AutomationClassification::create(
                    AutomationClassification::LIKELY_HUMAN_OR_INTERACTIVE,
                    self::quiet_confidence($evidence),
                    $families,
                    self::finalize_reasons($reasons, $evidence, $core, AutomationClassification::LIKELY_HUMAN_OR_INTERACTIVE),
                    false,
                    $privileged
                );
            }

            $reasons[] = AbuseSignalReason::AUTOMATION_CONTEXT;

            return AutomationClassification::create(
                AutomationClassification::GENERIC_AUTOMATION,
                AutomationClassification::CONFIDENCE_LOW,
                $families,
                self::finalize_reasons($reasons, $evidence, $core, AutomationClassification::GENERIC_AUTOMATION),
                false,
                $privileged
            );
        }

        // HUMAN requires genuinely quiet evidence (every
        // measured band at ELEVATED or below): anything hotter
        // reads GENERIC at most, even on interactive routes —
        // drastic human-likeness claims need quiet evidence.
        $max_rank = 0;

        foreach ([$freq_rank, $prob_rank] as $rank) {
            if ($rank !== null && $rank > $max_rank) {
                $max_rank = $rank;
            }
        }

        if ($privileged) {
            $reasons[] = AbuseSignalReason::PRIVILEGED_CONTEXT;
        }

        if ($interactive && $max_rank <= 2) {
            $families[] = EvidenceFamily::CONTEXT;
            $reasons[]  = AbuseSignalReason::INTERACTIVE_CONTEXT;

            return AutomationClassification::create(
                AutomationClassification::LIKELY_HUMAN_OR_INTERACTIVE,
                self::capped_medium($evidence),
                $families,
                self::finalize_reasons($reasons, $evidence, $core, AutomationClassification::LIKELY_HUMAN_OR_INTERACTIVE),
                false,
                $privileged
            );
        }

        if (!$interactive) {
            $families[] = EvidenceFamily::CONTEXT;
            $reasons[]  = AbuseSignalReason::AUTOMATION_CONTEXT;
        }

        return AutomationClassification::create(
            AutomationClassification::GENERIC_AUTOMATION,
            self::generic_confidence($evidence),
            $families,
            self::finalize_reasons($reasons, $evidence, $core, AutomationClassification::GENERIC_AUTOMATION),
            false,
            $privileged
        );
    }

    private static function quiet_confidence(AutomationEvidence $evidence): string
    {
        $frequency = $evidence->frequency();
        $probing   = $evidence->probing();

        $solid = ($frequency !== null && $frequency->confidence() !== FrequencyAssessment::CONFIDENCE_LOW)
            || ($probing !== null && $probing->confidence() !== ProbingAssessment::CONFIDENCE_LOW);

        return $solid
            ? AutomationClassification::CONFIDENCE_MEDIUM
            : AutomationClassification::CONFIDENCE_LOW;
    }

    private static function capped_medium(AutomationEvidence $evidence): string
    {
        if ($evidence->is_saturated()) {
            return AutomationClassification::CONFIDENCE_LOW;
        }

        return AutomationClassification::CONFIDENCE_MEDIUM;
    }

    private static function generic_confidence(AutomationEvidence $evidence): string
    {
        if ($evidence->is_saturated()) {
            return AutomationClassification::CONFIDENCE_LOW;
        }

        $frequency = $evidence->frequency();
        $probing   = $evidence->probing();

        $hot = ($frequency !== null && $frequency->confidence() === FrequencyAssessment::CONFIDENCE_HIGH)
            || ($probing !== null && $probing->confidence() === ProbingAssessment::CONFIDENCE_HIGH);

        return $hot
            ? AutomationClassification::CONFIDENCE_MEDIUM
            : AutomationClassification::CONFIDENCE_LOW;
    }

    /**
     * Trust overlay: quiet or generic evidence under explicit
     * server-side trust becomes EXPECTED_AUTOMATION with the
     * original trail preserved; strong classes keep their
     * class (anomaly path handles the marker). Trust without
     * evidence stays INSUFFICIENT — registration alone, with
     * nothing observed, classifies nothing.
     */
    private static function apply_trust(
        AutomationClassification $base,
        ExpectedAutomation $trust,
        bool $privileged
    ): AutomationClassification {
        if (!$trust->is_trusted()) {
            return $base;
        }

        if ($base->class() !== AutomationClassification::LIKELY_HUMAN_OR_INTERACTIVE
            && $base->class() !== AutomationClassification::GENERIC_AUTOMATION) {
            return $base;
        }

        $reasons  = array_merge($base->reasons(), [AbuseSignalReason::EXPECTED_CONTEXT]);
        $families = array_merge($base->families(), [EvidenceFamily::EXPECTED_AUTOMATION]);

        $confidence = $base->confidence() === AutomationClassification::CONFIDENCE_HIGH
            ? AutomationClassification::CONFIDENCE_MEDIUM
            : $base->confidence();

        $deduped = [];

        foreach ($reasons as $reason) {
            if (!in_array($reason, $deduped, true)) {
                $deduped[] = $reason;
            }
        }

        return AutomationClassification::create(
            AutomationClassification::EXPECTED_AUTOMATION,
            $confidence,
            $families,
            array_slice($deduped, 0, AbuseSignalReason::MAX_REASONS),
            $base->is_degraded(),
            $privileged
        );
    }

    /**
     * Append NAT ambiguity where anonymous multi-family
     * evidence classifies GENERIC or above, then cap length
     * preserving priority order.
     *
     * @param array<int,string> $reasons
     * @param array<int,string> $core
     * @return array<int,string>
     */
    private static function finalize_reasons(array $reasons, AutomationEvidence $evidence, array $core, string $class): array
    {
        $observation = $evidence->observation();

        $counts_as_automation = $class === AutomationClassification::GENERIC_AUTOMATION
            || $class === AutomationClassification::PROBING_AUTOMATION
            || $class === AutomationClassification::ABUSIVE_AUTOMATION;

        if ($counts_as_automation && !$observation->is_authenticated() && count($core) >= 2) {
            $reasons[] = AbuseSignalReason::NAT_AMBIGUITY;
        }

        $deduped = [];

        foreach ($reasons as $reason) {
            if (!in_array($reason, $deduped, true)) {
                $deduped[] = $reason;
            }
        }

        return array_slice($deduped, 0, AbuseSignalReason::MAX_REASONS);
    }
}
