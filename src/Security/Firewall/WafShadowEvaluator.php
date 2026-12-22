<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Pure deterministic shadow-block evaluator (M6.8).
 *
 * Models the M6.7 authorization chain as a simulation: given
 * bounded observations, would a future enforcement policy
 * have denied this request? The answer is advisory only —
 * the effective action stays monitor by construction, and
 * this type never touches WordPress, I/O, persistence, or
 * any response path.
 *
 * Modeled chain (any miss yields would_block = false):
 * shadow simulation enabled; observations exist; full
 * evaluation integrity (complete, untruncated, zero rule
 * failures); per-observation eligibility requiring a
 * block-capable rule at the exact revision, an observation
 * target the rule declares exactly (source and
 * representation), HIGH minimum confidence, an enabled
 * category, LOW false-positive risk, candidate-eligible
 * evidence, and no editor-context downgrade.
 *
 * The target check deserves one sentence: production
 * matchers only emit on declared targets, so the decision
 * engine can trust emission-side discipline — but shadow
 * metadata mirrors bypass emission, so the simulation
 * enforces declared-target coverage explicitly. Exact
 * (source, representation) matching is what makes
 * source- and representation-scoped candidacy analysis
 * sound: value evidence can never model would-block under
 * a path-declaring mirror, and dormant views stay
 * non-evidentiary even if ever observed. Evidence binding
 * completes the exact candidate tuple: only policy-listed
 * evidence codes participate.
 *
 * The frozen bar (HIGH confidence floor, LOW risk ceiling)
 * mirrors conservatively deployable blocking semantics, so
 * shadow telemetry approximates a policy Kumaro Shield
 * could plausibly run later — never an artificially
 * maximized would-block count. Deterministic: identical
 * inputs always yield identical results in identical order.
 */
final class WafShadowEvaluator
{
    /**
     * Closed diagnostic for shadow-stage failure. Recorded on
     * the runtime result only; shadow failures reuse the fixed
     * log line and never open a new high-volume channel.
     */
    public const FAILURE_CODE = 'shadow_evaluation_failed';

    /**
     * @var array<string,int>
     */
    private static $ranks = [
        'low'    => 0,
        'medium' => 1,
        'high'   => 2,
    ];

    private function __construct()
    {
    }

    public static function evaluate(
        RequestContext $context,
        WafEvaluationResult $evaluation,
        ShadowPolicy $policy,
        ?WafRuleRegistry $registry = null
    ): WafShadowResult {
        $rules = $registry !== null ? $registry : BuiltinWafRuleRegistry::defaults();

        $observations = $evaluation->observations();
        $count        = count($observations);

        if (!$policy->is_enabled()) {
            return self::negative(
                $evaluation,
                WafShadowResult::REASON_DISABLED,
                $policy->policy_version()
            );
        }

        if ($count === 0) {
            return self::negative(
                $evaluation,
                WafShadowResult::REASON_NO_OBSERVATIONS,
                $policy->policy_version()
            );
        }

        if (!$evaluation->inspection_complete() || $evaluation->truncated() || $evaluation->failed_count() > 0) {
            return self::negative(
                $evaluation,
                WafShadowResult::REASON_INCOMPLETE_INSPECTION,
                $policy->policy_version()
            );
        }

        $by_id = [];

        foreach ($rules->entries() as $entry) {
            $by_id[$entry['rule']->rule_id()] = $entry['rule'];
        }

        $adjustment = WafContextAdjustment::classify($context);

        $eligible       = [];
        $saw_ineligible = false;
        $saw_confidence = false;
        $saw_category   = false;
        $saw_context    = false;
        $saw_fp         = false;
        $saw_evidence   = false;

        foreach ($observations as $observation) {
            $rule = isset($by_id[$observation->rule_id()]) ? $by_id[$observation->rule_id()] : null;

            if ($rule === null || $rule->revision() !== $observation->revision()) {
                // Unknown rule or revision drift: shadow authority
                // is keyed to rule_id + revision, so neither
                // direction inherits anything.
                $saw_ineligible = true;

                continue;
            }

            if ($rule->action_capability() !== WafRule::CAPABILITY_BLOCK_CAPABLE) {
                $saw_ineligible = true;

                continue;
            }

            if (!self::target_covered($rule, $observation)) {
                $saw_ineligible = true;

                continue;
            }

            $confidence_rank = isset(self::$ranks[$observation->confidence()])
                ? self::$ranks[$observation->confidence()]
                : -1;

            if ($confidence_rank < self::$ranks[WafRule::CONFIDENCE_HIGH]) {
                $saw_confidence = true;

                continue;
            }

            if (!self::category_enabled($policy, $observation->category())) {
                $saw_category = true;

                continue;
            }

            if (WafContextAdjustment::is_editor_adjustment($adjustment)
                && $rule->false_positive_risk() === WafRule::RISK_HIGH) {
                // Editor downgrade precedes the risk gate on
                // purpose (mirrors the decision engine): the
                // downgrade exists precisely for high-risk rules
                // in editor hands.
                $saw_context = true;

                continue;
            }

            if ($rule->false_positive_risk() !== WafRule::RISK_LOW) {
                $saw_fp = true;

                continue;
            }

            if (!self::evidence_eligible($policy, $observation->evidence_code())) {
                $saw_evidence = true;

                continue;
            }

            $eligible[] = $observation;
        }

        if ($eligible === []) {
            if ($saw_ineligible) {
                $reason = WafShadowResult::REASON_RULE_NOT_ELIGIBLE;
            } elseif ($saw_confidence) {
                $reason = WafShadowResult::REASON_INSUFFICIENT_CONFIDENCE;
            } elseif ($saw_category) {
                $reason = WafShadowResult::REASON_CATEGORY_DISABLED;
            } elseif ($saw_context) {
                $reason = WafShadowResult::REASON_CONTEXT_ADJUSTMENT;
            } elseif ($saw_fp) {
                $reason = WafShadowResult::REASON_FALSE_POSITIVE_RISK;
            } elseif ($saw_evidence) {
                $reason = WafShadowResult::REASON_EVIDENCE_NOT_ELIGIBLE;
            } else {
                $reason = WafShadowResult::REASON_NO_ELIGIBLE_EVIDENCE;
            }

            return self::negative($evaluation, $reason, $policy->policy_version());
        }

        $rule_ids = [];
        $categories = [];
        $evidence_codes = [];
        $severity_rank = -1;
        $confidence_rank = -1;
        $highest_severity = '';
        $highest_confidence = '';

        foreach ($eligible as $observation) {
            $rule_ids[]       = $observation->rule_id();
            $categories[]     = $observation->category();
            $evidence_codes[] = $observation->evidence_code();

            $severity = $observation->severity();

            if (isset(self::$ranks[$severity]) && self::$ranks[$severity] > $severity_rank) {
                $severity_rank    = self::$ranks[$severity];
                $highest_severity = $severity;
            }

            $confidence = $observation->confidence();

            if (isset(self::$ranks[$confidence]) && self::$ranks[$confidence] > $confidence_rank) {
                $confidence_rank    = self::$ranks[$confidence];
                $highest_confidence = $confidence;
            }
        }

        $rule_ids       = array_values(array_unique($rule_ids));
        $categories     = array_values(array_unique($categories));
        $evidence_codes = array_values(array_unique($evidence_codes));

        sort($rule_ids, SORT_STRING);
        sort($categories, SORT_STRING);
        sort($evidence_codes, SORT_STRING);

        $truncated = false;

        if (count($rule_ids) > WafShadowResult::MAX_ELIGIBLE_RULE_IDS) {
            $rule_ids  = array_slice($rule_ids, 0, WafShadowResult::MAX_ELIGIBLE_RULE_IDS);
            $truncated = true;
        }

        if (count($categories) > WafShadowResult::MAX_ELIGIBLE_CATEGORIES) {
            $categories = array_slice($categories, 0, WafShadowResult::MAX_ELIGIBLE_CATEGORIES);
            $truncated  = true;
        }

        if (count($evidence_codes) > WafShadowResult::MAX_ELIGIBLE_EVIDENCE_CODES) {
            $evidence_codes = array_slice($evidence_codes, 0, WafShadowResult::MAX_ELIGIBLE_EVIDENCE_CODES);
            $truncated      = true;
        }

        return WafShadowResult::create(
            $evaluation->request_id(),
            true,
            WafShadowResult::EFFECTIVE_MONITOR,
            WafShadowResult::REASON_WOULD_BLOCK_EVIDENCE,
            $policy->policy_version(),
            $rule_ids,
            $highest_severity,
            $highest_confidence,
            $evaluation->inspection_complete(),
            $categories,
            $evidence_codes,
            $truncated
        );
    }

    private static function negative(
        WafEvaluationResult $evaluation,
        string $reason,
        int $policy_version
    ): WafShadowResult {
        return WafShadowResult::create(
            $evaluation->request_id(),
            false,
            WafShadowResult::EFFECTIVE_MONITOR,
            $reason,
            $policy_version,
            [],
            '',
            '',
            $evaluation->inspection_complete(),
            [],
            [],
            false
        );
    }

    private static function category_enabled(ShadowPolicy $policy, string $category): bool
    {
        $enabled = $policy->enabled_categories();

        if ($enabled === []) {
            return true;
        }

        return in_array($category, $enabled, true);
    }

    /**
     * Whether the observation arrived on an exact declared
     * target of the rule (source and representation). Value
     * evidence can never satisfy a path-declaring mirror and
     * vice versa; dormant views stay non-evidentiary even if
     * ever observed.
     */
    private static function target_covered(WafRule $rule, WafObservation $observation): bool
    {
        foreach ($rule->inspection_targets() as $target) {
            if ($target['source'] === $observation->target_source()
                && $target['representation'] === $observation->target_representation()) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether the evidence code participates in this analysis.
     * An empty policy list admits everything the other gates
     * admit; candidate analysis pins an explicit list so
     * sibling evidence from the same rule stays monitor-only.
     */
    private static function evidence_eligible(ShadowPolicy $policy, string $evidence_code): bool
    {
        $eligible = $policy->eligible_evidence_codes();

        if ($eligible === []) {
            return true;
        }

        return in_array($evidence_code, $eligible, true);
    }
}
