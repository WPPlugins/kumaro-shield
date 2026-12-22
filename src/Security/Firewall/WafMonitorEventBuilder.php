<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Bounded monitor-mode event-context builder (M6.5).
 *
 * Pure aggregation only: identifiers, counts, maxima, one
 * reason code, route class, and capped identifier lists.
 * No payload snippets, no parameter values, no header or
 * cookie values, no credential material, no client IP, no
 * user identity, no observation metadata copies, no stack
 * traces, no absolute paths. Observation metadata is
 * deliberately never read here — only rule IDs, categories,
 * and evidence codes (all bounded machine identifiers).
 *
 * Output is shaped for direct use as M2 SecurityEvent
 * context (scalars plus one level of scalar lists) and
 * stays within the M2 sanitizer bounds by construction:
 * far fewer than 32 top-level keys and 128 nested values,
 * short strings only.
 */
final class WafMonitorEventBuilder
{
    /**
     * Maximum rule IDs carried per event; overflow sets
     * event_truncated instead of growing the list.
     */
    public const MAX_EVENT_RULE_IDS = 8;

    /**
     * Maximum distinct categories carried per event.
     */
    public const MAX_EVENT_CATEGORIES = 8;

    /**
     * Maximum distinct evidence codes carried per event.
     */
    public const MAX_EVENT_EVIDENCE_CODES = 16;

    /**
     * Closed runtime-failure vocabulary. Machine codes only;
     * raw exception messages never leave this layer because
     * they may embed hostile request data.
     */
    public const FAILURE_CONTEXT_BUILD   = 'context_build_failed';
    public const FAILURE_SURFACE_BUILD   = 'surface_build_failed';
    public const FAILURE_EVALUATION      = 'evaluation_failed';
    public const FAILURE_DECISION        = 'decision_failed';
    public const FAILURE_EVENT_DISPATCH  = 'event_dispatch_failed';
    public const FAILURE_UNEXPECTED_BLOCK = 'unexpected_block_decision';

    private function __construct()
    {
    }

    /**
     * Whether an evaluated request warrants a waf.observed event.
     *
     * Exactly one condition: at least one observation exists.
     * ALLOW with zero observations emits nothing (normal traffic
     * must not flood storage); incomplete inspection without
     * observations also emits nothing — incompleteness alone is
     * not an event, it is carried inside the observed event when
     * observations exist.
     */
    public static function should_emit_observed(WafEvaluationResult $evaluation): bool
    {
        return $evaluation->observation_count() > 0;
    }

    /**
     * Build the bounded waf.observed context.
     *
     * Reads only: request ID, action, counts, maxima, reason
     * code, completeness flag, route class, and the three
     * capped identifier lists. Never reads values, metadata,
     * headers, cookies, bodies, or identity.
     *
     * @return array<string,scalar|null|array<int|string,scalar|null>>
     */
    public static function build_observed_context(
        RequestContext $context,
        WafEvaluationResult $evaluation,
        WafDecision $decision
    ): array {
        $rule_ids = [];
        $categories = [];
        $evidence_codes = [];

        foreach ($evaluation->observations() as $observation) {
            $rule_ids[]       = $observation->rule_id();
            $categories[]     = $observation->category();
            $evidence_codes[] = $observation->evidence_code();
        }

        $rule_ids       = array_values(array_unique($rule_ids));
        $categories     = array_values(array_unique($categories));
        $evidence_codes = array_values(array_unique($evidence_codes));

        sort($rule_ids, SORT_STRING);
        sort($categories, SORT_STRING);
        sort($evidence_codes, SORT_STRING);

        $truncated = $evaluation->truncated();

        if (count($rule_ids) > self::MAX_EVENT_RULE_IDS) {
            $rule_ids  = array_slice($rule_ids, 0, self::MAX_EVENT_RULE_IDS);
            $truncated = true;
        }

        if (count($categories) > self::MAX_EVENT_CATEGORIES) {
            $categories = array_slice($categories, 0, self::MAX_EVENT_CATEGORIES);
            $truncated  = true;
        }

        if (count($evidence_codes) > self::MAX_EVENT_EVIDENCE_CODES) {
            $evidence_codes = array_slice($evidence_codes, 0, self::MAX_EVENT_EVIDENCE_CODES);
            $truncated      = true;
        }

        return [
            'request_id'           => $evaluation->request_id(),
            'action'               => $decision->action(),
            'observation_count'    => $evaluation->observation_count(),
            'highest_severity'     => $decision->highest_severity(),
            'highest_confidence'   => $decision->highest_confidence(),
            'inspection_complete'  => $evaluation->inspection_complete() ? true : false,
            'route_class'          => $context->route_class(),
            'rule_ids'             => $rule_ids,
            'categories'           => $categories,
            'evidence_codes'       => $evidence_codes,
            'event_truncated'      => $truncated ? true : false,
            'decision_reason_code' => $decision->decision_reason_code(),
        ];
    }

    /**
     * Conservative monitor-event severity mapping.
     *
     * WAF severity is potential impact, not proven malice, so it
     * is never escalated: high or medium observation severity
     * maps to M2 medium, low maps to M2 low. Critical is never
     * produced by monitor telemetry. Returns the M2 severity
     * machine value (low|medium) for the caller to convert.
     */
    public static function observed_severity_value(WafDecision $decision): string
    {
        $highest = $decision->highest_severity();

        if ($highest === WafRule::SEVERITY_HIGH || $highest === WafRule::SEVERITY_MEDIUM) {
            return 'medium';
        }

        return 'low';
    }

    /**
     * Build the bounded waf.runtime_failed context.
     *
     * Carries only the opaque request ID (or the literal
     * unknown when no context exists), the closed failure
     * code, and the route class (or other when unknown).
     * No messages, no traces, no paths, no payload.
     *
     * @param mixed $request_id Untrusted candidate; coerced to a bounded ID or unknown.
     * @param mixed $route_class Untrusted candidate; coerced to the closed vocabulary.
     * @return array<string,scalar|null|array<int|string,scalar|null>>
     */
    public static function build_failure_context($request_id, string $failure_code, $route_class): array
    {
        return [
            'request_id'   => self::coerce_request_id($request_id),
            'failure_code' => self::coerce_failure_code($failure_code),
            'route_class'  => RouteClass::coerce($route_class),
        ];
    }

    /**
     * @return array<int,string>
     */
    public static function failure_codes(): array
    {
        return [
            self::FAILURE_CONTEXT_BUILD,
            self::FAILURE_SURFACE_BUILD,
            self::FAILURE_EVALUATION,
            self::FAILURE_DECISION,
            self::FAILURE_EVENT_DISPATCH,
            self::FAILURE_UNEXPECTED_BLOCK,
        ];
    }

    public static function is_valid_failure_code(string $code): bool
    {
        return in_array($code, self::failure_codes(), true);
    }

    /**
     * Build the bounded shadow-block context (M6.8).
     *
     * Carries exactly the documented shadow vocabulary —
     * identifiers, codes, maxima, route, version, and the
     * would-block flag — plus the cap companion
     * event_truncated. The shadow result already holds
     * capped aggregates, so this method serializes without
     * re-reading evidence. Never reads values, metadata,
     * headers, cookies, bodies, identity, or IP.
     *
     * @return array<string,scalar|null|array<int|string,scalar|null>>
     */
    public static function build_shadow_context(
        RequestContext $context,
        WafShadowResult $shadow
    ): array {
        return [
            'request_id'         => $shadow->request_id(),
            'would_block'        => $shadow->would_block() ? true : false,
            'eligible_rule_ids'  => $shadow->eligible_rule_ids(),
            'categories'         => $shadow->categories(),
            'evidence_codes'     => $shadow->evidence_codes(),
            'highest_severity'   => $shadow->highest_severity(),
            'highest_confidence' => $shadow->highest_confidence(),
            'route_class'        => $context->route_class(),
            'policy_version'     => $shadow->policy_version(),
            'reason_code'        => $shadow->reason_code(),
            'event_truncated'    => $shadow->event_truncated() ? true : false,
        ];
    }

    /**
     * Conservative shadow-event severity mapping, mirroring
     * the observed mapping: high or medium evidence maps to
     * medium, low maps to low. A simulation never produces
     * critical or high telemetry.
     *
     * @param mixed $highest_severity Untrusted severity aggregate.
     */
    public static function shadow_severity_value($highest_severity): string
    {
        if ($highest_severity === WafRule::SEVERITY_HIGH
            || $highest_severity === WafRule::SEVERITY_MEDIUM) {
            return 'medium';
        }

        return 'low';
    }

    /**
     * Maximum evidence codes carried per blocked context.
     */
    public const MAX_BLOCKED_EVIDENCE_CODES = 16;

    /**
     * Build the bounded executed-denial context (M6.11).
     *
     * Prepared when enforcement concludes should-block so a
     * post-commitment hook can persist exactly one forensic
     * row; dispatched only after the response adapter
     * commits the denial, never before. Carries the
     * authorized tuple, bounded evidence codes, maxima,
     * versions, route, and response status — identifiers
     * and codes only. No raw path, no target name beyond
     * the authorized rule vocabulary, no values, no
     * headers, no cookies, no bodies, no identity, no IP.
     *
     * The response status travels as a plain integer so
     * this domain never imports response code; callers pass
     * the planned status through.
     *
     * Key naming avoids the M2 sanitizer's sensitive
     * fragments by construction: `auth_version` carries
     * the authorization version because `authorization_*`
     * would be redacted as an authorization secret (found
     * live in M6.11 validation and fixed the same day).
     *
     * @return array<string,scalar|null|array<int|string,scalar|null>>
     */
    public static function build_blocked_context(
        RequestContext $context,
        WafEnforcementResult $enforcement,
        int $response_status
    ): array {
        $codes = array_values(array_unique($enforcement->evidence_codes()));

        sort($codes, SORT_STRING);

        if (count($codes) > self::MAX_BLOCKED_EVIDENCE_CODES) {
            $codes = array_slice($codes, 0, self::MAX_BLOCKED_EVIDENCE_CODES);
        }

        return [
            'request_id'            => $enforcement->request_id(),
            'rule_id'               => $enforcement->authorized_rule_id(),
            'revision'              => $enforcement->authorized_revision(),
            'category'              => $enforcement->category(),
            'evidence_codes'        => $codes,
            'highest_confidence'    => $enforcement->highest_confidence(),
            'policy_version'        => $enforcement->policy_version(),
            'auth_version'          => $enforcement->authorization_version(),
            'response_status'       => $response_status,
            'route_class'           => $context->route_class(),
        ];
    }

    /**
     * @param mixed $candidate
     */
    private static function coerce_request_id($candidate): string
    {
        if (is_string($candidate)
            && $candidate !== ''
            && strlen($candidate) <= FirewallBounds::MAX_REQUEST_ID_LENGTH
            && preg_match('/^[A-Za-z0-9_\\-]{1,64}$/', $candidate) === 1) {
            return $candidate;
        }

        return 'unknown';
    }

    private static function coerce_failure_code(string $code): string
    {
        if (self::is_valid_failure_code($code)) {
            return $code;
        }

        return self::FAILURE_DECISION;
    }
}
