<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Pure deterministic policy decision engine (M6.4 foundation).
 *
 * Answers one question — "given bounded observations, what
 * action would policy recommend?" — and executes nothing. No
 * WordPress APIs, no I/O, no request mutation, no response
 * path, no events, no persistence, no cross-request state.
 * OBSERVATION != DECISION != ENFORCEMENT is structural: this
 * engine reads evaluated evidence and emits a recommendation
 * value; a later milestone owns runtime enforcement.
 *
 * Deterministic precedence (first match wins):
 *   1. disabled policy → ALLOW (evidence preserved, untouched);
 *   2. no observations → ALLOW when complete, else MONITOR;
 *   3. monitor-only mode → MONITOR, always;
 *   4. evaluation without full integrity (incomplete,
 *      truncated, or failed rules) → MONITOR, unless the
 *      future allow_incomplete_block flag is explicitly set;
 *   5. per-observation block eligibility — ALL required:
 *      block-capable rule, confidence at/above the policy
 *      minimum, enabled category, no editor-context downgrade
 *      for HIGH false-positive-risk evidence, otherwise
 *      acceptable false-positive risk;
 *   6. any survivor → BLOCK, otherwise MONITOR with the most
 *      informative refusal reason.
 *
 * Context precedes false-positive-risk screening on purpose:
 * the downgrade exists specifically for high-risk rules in
 * editor hands, so it must see them before the risk gate
 * refuses them — otherwise the adjustment could never change
 * an outcome and context_adjusted would be dead by
 * construction.
 *
 * Severity never gates BLOCK (impact alone is not evidence);
 * multiple MEDIUMs never sum to HIGH (no correlation engine
 * exists — CROSS_SIGNAL_CORRELATION = DEFERRED); outcomes do
 * not depend on observation order. Rule metadata resolves
 * through the given registry (builtin defaults when omitted);
 * unknown rules and revision mismatches fail safe toward
 * monitor-only treatment.
 */
final class WafDecisionEngine
{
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

    public static function decide(
        RequestContext $context,
        WafEvaluationResult $evaluation,
        WafPolicy $policy,
        ?WafRuleRegistry $registry = null
    ): WafDecision {
        $rules = $registry !== null ? $registry : BuiltinWafRuleRegistry::defaults();

        $observations = $evaluation->observations();
        $count        = count($observations);

        $highest_severity   = '';
        $highest_confidence = '';
        $severity_rank      = -1;
        $confidence_rank    = -1;

        foreach ($observations as $observation) {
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

        $integrity = $evaluation->inspection_complete()
            && !$evaluation->truncated()
            && $evaluation->failed_count() === 0;

        if ($policy->is_disabled()) {
            return WafDecision::create(
                $evaluation->request_id(),
                WafDecision::ACTION_ALLOW,
                $policy->mode(),
                $policy->policy_version(),
                $count,
                $highest_severity,
                $highest_confidence,
                WafDecision::REASON_ALLOW_DISABLED,
                $integrity,
                false
            );
        }

        if ($count === 0) {
            if ($integrity) {
                return WafDecision::create(
                    $evaluation->request_id(),
                    WafDecision::ACTION_ALLOW,
                    $policy->mode(),
                    $policy->policy_version(),
                    0,
                    '',
                    '',
                    WafDecision::REASON_NO_OBSERVATIONS,
                    true,
                    false
                );
            }

            return WafDecision::create(
                $evaluation->request_id(),
                WafDecision::ACTION_MONITOR,
                $policy->mode(),
                $policy->policy_version(),
                0,
                '',
                '',
                WafDecision::REASON_MONITOR_INCOMPLETE_INSPECTION,
                false,
                false
            );
        }

        if ($policy->mode() === WafPolicyMode::MONITOR_ONLY) {
            return WafDecision::create(
                $evaluation->request_id(),
                WafDecision::ACTION_MONITOR,
                $policy->mode(),
                $policy->policy_version(),
                $count,
                $highest_severity,
                $highest_confidence,
                WafDecision::REASON_MONITOR_ONLY_POLICY,
                $integrity,
                false
            );
        }

        if (!$integrity && !$policy->allow_incomplete_block()) {
            // INCOMPLETE_INSPECTION != BLOCK_REASON: coverage gaps
            // downgrade to MONITOR under every v1 preset. The
            // explicit future flag is the only override, and no
            // shipped preset sets it.
            return WafDecision::create(
                $evaluation->request_id(),
                WafDecision::ACTION_MONITOR,
                $policy->mode(),
                $policy->policy_version(),
                $count,
                $highest_severity,
                $highest_confidence,
                WafDecision::REASON_MONITOR_INCOMPLETE_INSPECTION,
                false,
                false
            );
        }

        $by_id = [];

        foreach ($rules->entries() as $entry) {
            $by_id[$entry['rule']->rule_id()] = $entry['rule'];
        }

        $minimum_rank = isset(self::$ranks[$policy->minimum_block_confidence()])
            ? self::$ranks[$policy->minimum_block_confidence()]
            : 2;

        $adjustment = $policy->context_adjustments()
            ? WafContextAdjustment::classify($context)
            : WafContextAdjustment::OTHER;

        $saw_capable = false;
        $saw_fp      = false;
        $saw_context = false;

        foreach ($observations as $observation) {
            $rule = isset($by_id[$observation->rule_id()]) ? $by_id[$observation->rule_id()] : null;

            if ($rule === null || $rule->revision() !== $observation->revision()) {
                // Unknown rule or revision drift: fail safe
                // toward monitor-only treatment, never toward
                // assumed capability.
                continue;
            }

            if ($rule->action_capability() !== WafRule::CAPABILITY_BLOCK_CAPABLE) {
                continue;
            }

            $saw_capable = true;

            $confidence_rank = isset(self::$ranks[$observation->confidence()])
                ? self::$ranks[$observation->confidence()]
                : -1;

            if ($confidence_rank < $minimum_rank) {
                continue;
            }

            if (!self::category_enabled($policy, $observation->category())) {
                continue;
            }

            if (WafContextAdjustment::is_editor_adjustment($adjustment)
                && $rule->false_positive_risk() === WafRule::RISK_HIGH) {
                // Editor downgrade first: the observation stands,
                // the recommendation softens. AUTHENTICATED_ADMIN
                // != BYPASS — nothing is erased, nothing is
                // allowed through silently; it monitors instead.
                // Evaluated before the risk gate because the
                // downgrade exists precisely for high-risk rules
                // in editor hands.
                $saw_context = true;

                continue;
            }

            if (!self::risk_eligible($policy, $rule->false_positive_risk())) {
                $saw_fp = true;

                continue;
            }

            return WafDecision::create(
                $evaluation->request_id(),
                WafDecision::ACTION_BLOCK,
                $policy->mode(),
                $policy->policy_version(),
                $count,
                $highest_severity,
                $highest_confidence,
                WafDecision::REASON_BLOCK_HIGH_CONFIDENCE_EVIDENCE,
                $integrity,
                false
            );
        }

        if (!$saw_capable) {
            $reason = WafDecision::REASON_MONITOR_RULE_NOT_BLOCK_CAPABLE;
        } elseif ($saw_context) {
            $reason = WafDecision::REASON_MONITOR_CONTEXT_ADJUSTMENT;
        } elseif ($saw_fp) {
            $reason = WafDecision::REASON_MONITOR_FALSE_POSITIVE_RISK;
        } else {
            $reason = WafDecision::REASON_MONITOR_OBSERVATIONS;
        }

        return WafDecision::create(
            $evaluation->request_id(),
            WafDecision::ACTION_MONITOR,
            $policy->mode(),
            $policy->policy_version(),
            $count,
            $highest_severity,
            $highest_confidence,
            $reason,
            $integrity,
            $saw_context
        );
    }

    private static function category_enabled(WafPolicy $policy, string $category): bool
    {
        $enabled = $policy->enabled_categories();

        if ($enabled === []) {
            return true;
        }

        return in_array($category, $enabled, true);
    }

    /**
     * False-positive-risk eligibility. LOW always qualifies;
     * HIGH never does under v1 modes; MEDIUM qualifies only
     * under STRICT — selecting that mode IS the explicit
     * policy allowance, auditable on every decision it shapes.
     */
    private static function risk_eligible(WafPolicy $policy, string $risk): bool
    {
        if ($risk === WafRule::RISK_LOW) {
            return true;
        }

        if ($risk === WafRule::RISK_HIGH) {
            return false;
        }

        return $policy->mode() === WafPolicyMode::STRICT;
    }
}
