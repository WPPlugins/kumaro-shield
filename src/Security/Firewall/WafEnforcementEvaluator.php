<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Pure deterministic enforcement evaluator (M6.10).
 *
 * Answers one question — "does the exact authorized tuple
 * match this request's evaluated evidence under controlled
 * mode?" — and executes nothing. No WordPress APIs, no I/O,
 * no request mutation, no response path, no events, no
 * persistence, no cross-request state.
 *
 * Authority flows from the injected authorization package,
 * never from rule capability: production rules stay
 * monitor-only, so the monitor path cannot block even
 * when this evaluator runs. The companion WafDecision is
 * consumed only as an integrity anchor (same-request
 * binding via the opaque request ID); the monitor policy
 * behind it never vetoes and never permits — production
 * policy stays monitor-only by design.
 *
 * Deterministic precedence (first informative refusal wins):
 * mode off; empty observations; request-ID mismatch;
 * OPTIONS preflight (never casually blocked); incomplete,
 * truncated, or failed evaluation; then per-observation
 * exact-tuple gates (revision, source, representation,
 * evidence, confidence, category) with editor-context
 * downgrade refused for high-risk rules and a frozen
 * LOW-only false-positive ceiling for the rest. Any survivor
 * yields should_block = true.
 */
final class WafEnforcementEvaluator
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

    public static function evaluate(
        RequestContext $context,
        WafEvaluationResult $evaluation,
        WafDecision $decision,
        WafEnforcementAuthorization $authorization,
        WafEnforcementMode $mode,
        ?WafRuleRegistry $registry = null
    ): WafEnforcementResult {
        $rules = $registry !== null ? $registry : BuiltinWafRuleRegistry::defaults();

        if (!$mode->is_controlled()) {
            return self::negative(
                $evaluation,
                $authorization,
                WafEnforcementResult::REASON_MODE_OFF
            );
        }

        $observations = $evaluation->observations();

        if (count($observations) === 0) {
            return self::negative(
                $evaluation,
                $authorization,
                WafEnforcementResult::REASON_NO_OBSERVATIONS
            );
        }

        if ($decision->request_id() !== $evaluation->request_id()) {
            return self::negative(
                $evaluation,
                $authorization,
                WafEnforcementResult::REASON_REQUEST_MISMATCH
            );
        }

        if ($context->method()->value() === 'OPTIONS') {
            return self::negative(
                $evaluation,
                $authorization,
                WafEnforcementResult::REASON_OPTIONS_PREFLIGHT
            );
        }

        if (!$evaluation->inspection_complete() || $evaluation->truncated() || $evaluation->failed_count() > 0) {
            return self::negative(
                $evaluation,
                $authorization,
                WafEnforcementResult::REASON_INCOMPLETE_INSPECTION
            );
        }

        $by_id = [];

        foreach ($rules->entries() as $entry) {
            $by_id[$entry['rule']->rule_id()] = $entry['rule'];
        }

        $adjustment = WafContextAdjustment::classify($context);

        $eligible        = [];
        $saw_revision   = false;
        $saw_source     = false;
        $saw_representation = false;
        $saw_evidence   = false;
        $saw_confidence = false;
        $saw_category   = false;
        $saw_context    = false;
        $saw_fp         = false;

        foreach ($observations as $observation) {
            if ($observation->rule_id() !== $authorization->rule_id()
                || $observation->revision() !== $authorization->revision()) {
                $saw_revision = true;

                continue;
            }

            if ($observation->target_source() !== $authorization->source()) {
                $saw_source = true;

                continue;
            }

            if (!in_array($observation->target_representation(), $authorization->representations(), true)) {
                $saw_representation = true;

                continue;
            }

            if ($observation->evidence_code() !== $authorization->evidence_code()) {
                $saw_evidence = true;

                continue;
            }

            $confidence_rank = isset(self::$ranks[$observation->confidence()])
                ? self::$ranks[$observation->confidence()]
                : -1;
            $minimum_rank = isset(self::$ranks[$authorization->minimum_confidence()])
                ? self::$ranks[$authorization->minimum_confidence()]
                : 2;

            if ($confidence_rank < $minimum_rank) {
                $saw_confidence = true;

                continue;
            }

            if ($observation->category() !== $authorization->category()) {
                $saw_category = true;

                continue;
            }

            $rule = isset($by_id[$observation->rule_id()]) ? $by_id[$observation->rule_id()] : null;

            if ($rule === null || $rule->revision() !== $observation->revision()) {
                // Exact-revision metadata unavailable: refuse
                // rather than assume risk posture.
                $saw_revision = true;

                continue;
            }

            if (WafContextAdjustment::is_editor_adjustment($adjustment)
                && $rule->false_positive_risk() === WafRule::RISK_HIGH) {
                $saw_context = true;

                continue;
            }

            if ($rule->false_positive_risk() !== WafRule::RISK_LOW) {
                // Frozen LOW-only ceiling (mirrors the shadow
                // model): only low-risk rules are eligible under
                // v1 semantics. A future revision earning LOW
                // risk through review satisfies the same
                // authorization with zero code changes.
                $saw_fp = true;

                continue;
            }

            $eligible[] = $observation;
        }

        if ($eligible === []) {
            if ($saw_revision) {
                $reason = WafEnforcementResult::REASON_REVISION_MISMATCH;
            } elseif ($saw_source) {
                $reason = WafEnforcementResult::REASON_SOURCE_MISMATCH;
            } elseif ($saw_representation) {
                $reason = WafEnforcementResult::REASON_REPRESENTATION_MISMATCH;
            } elseif ($saw_evidence) {
                $reason = WafEnforcementResult::REASON_EVIDENCE_MISMATCH;
            } elseif ($saw_confidence) {
                $reason = WafEnforcementResult::REASON_INSUFFICIENT_CONFIDENCE;
            } elseif ($saw_category) {
                $reason = WafEnforcementResult::REASON_CATEGORY_MISMATCH;
            } elseif ($saw_context) {
                $reason = WafEnforcementResult::REASON_CONTEXT_ADJUSTMENT;
            } elseif ($saw_fp) {
                $reason = WafEnforcementResult::REASON_FALSE_POSITIVE_RISK;
            } else {
                $reason = WafEnforcementResult::REASON_NO_ELIGIBLE_EVIDENCE;
            }

            return self::negative($evaluation, $authorization, $reason);
        }

        $severity_rank      = -1;
        $confidence_rank    = -1;
        $highest_severity   = '';
        $highest_confidence = '';
        $evidence_codes     = [];

        foreach ($eligible as $observation) {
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

            $evidence_codes[] = $observation->evidence_code();
        }

        $evidence_codes = array_values(array_unique($evidence_codes));

        sort($evidence_codes, SORT_STRING);

        if (count($evidence_codes) > WafEnforcementResult::MAX_EVIDENCE_CODES) {
            $evidence_codes = array_slice($evidence_codes, 0, WafEnforcementResult::MAX_EVIDENCE_CODES);
        }

        return WafEnforcementResult::create(
            $evaluation->request_id(),
            true,
            WafEnforcementResult::REASON_SHOULD_BLOCK_EVIDENCE,
            $authorization->rule_id(),
            $authorization->revision(),
            WafPolicy::POLICY_VERSION,
            $authorization->authorization_version(),
            $authorization->category(),
            $highest_confidence,
            $highest_severity,
            $evaluation->inspection_complete(),
            $evidence_codes
        );
    }

    private static function negative(
        WafEvaluationResult $evaluation,
        WafEnforcementAuthorization $authorization,
        string $reason
    ): WafEnforcementResult {
        return WafEnforcementResult::create(
            $evaluation->request_id(),
            false,
            $reason,
            $authorization->rule_id(),
            $authorization->revision(),
            WafPolicy::POLICY_VERSION,
            $authorization->authorization_version(),
            $authorization->category(),
            '',
            '',
            $evaluation->inspection_complete()
        );
    }
}
