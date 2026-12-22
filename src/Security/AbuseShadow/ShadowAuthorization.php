<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseShadow;

/**
 * Pure seventeen-gate hypothetical authorizer (M7.11).
 *
 * Evaluates the closed M7.10 gate set against a synthetic
 * policy, a candidate-specific authority, bounded evidence,
 * and a policy decision — deterministically, without I/O of
 * any kind (no WP globals, no DB, no filesystem, no
 * network, no events, no clock, no response mutation).
 *
 * Semantics are absolute: any single failed gate denies
 * restrictive hypothetical authority and the effective
 * action stays MONITOR. A fully passing synthetic
 * evaluation still authorizes nothing real — it records
 * that the gates WOULD have permitted the bounded
 * hypothetical action, which is the entire purpose of
 * shadow modeling (WOULD_RESTRICT != RESTRICT).
 *
 * Unexpected evaluation trouble fails closed against
 * authority (all gates FAIL, MONITOR throughout): pure
 * objects must never produce restrictive results from
 * uncertainty. No request availability is at stake —
 * nothing here is wired to any request path.
 */
final class ShadowAuthorization
{
    private function __construct()
    {
    }

    /**
     * Evaluate all seventeen gates in fixed order and shape
     * the immutable outcome. Never throws on semantic input:
     * gate failures are data, and unexpected engine trouble
     * resolves to the fail-closed error result.
     */
    public static function authorize(
        ShadowPolicy $policy,
        ShadowAuthority $authority,
        ShadowEvidence $evidence,
        ShadowPolicyDecision $decision
    ): ShadowAuthorizationResult {
        try {
            return self::evaluate($policy, $authority, $evidence, $decision);
        } catch (\Throwable $failure) {
            unset($failure);

            return ShadowAuthorizationResult::evaluation_error(
                $policy->policy_version(),
                $policy->supported_model_versions(),
                $policy->candidate_revision(),
                $policy->candidate_id()
            );
        }
    }

    /**
     * @throws \RuntimeException On internal evaluation defects only
     *     (never on gate failure — failure is data).
     */
    private static function evaluate(
        ShadowPolicy $policy,
        ShadowAuthority $authority,
        ShadowEvidence $evidence,
        ShadowPolicyDecision $decision
    ): ShadowAuthorizationResult {
        $gates = [
            ShadowGate::GLOBAL_ENABLED           => $evidence->is_global_enabled(),
            ShadowGate::EMERGENCY_DISABLE_CLEAR  => !$evidence->is_emergency_disable_active(),
            ShadowGate::ACTOR_KNOWN              => $evidence->is_actor_known(),
            ShadowGate::STATE_COMPLETE           => $evidence->is_state_complete(),
            ShadowGate::STATE_NON_DEGRADED       => !$evidence->is_state_degraded() && !$evidence->is_state_saturated(),
            ShadowGate::MODEL_VERSIONS           => ShadowModelVersions::equals(
                $evidence->model_versions(),
                $policy->supported_model_versions()
            ),
            ShadowGate::POLICY_VERSION           => $evidence->policy_version() === $policy->policy_version(),
            ShadowGate::EVIDENCE_FAMILIES        => count($evidence->families()) >= $policy->min_families(),
            ShadowGate::CANDIDATE_CONDITION      => in_array($evidence->classification(), $policy->allowed_classes(), true)
                && in_array($evidence->risk_band(), $policy->allowed_risk_bands(), true),
            ShadowGate::NAT_SAFETY               => !($evidence->is_nat_ambiguous() && !$policy->allows_uncertain_nat()),
            ShadowGate::ROUTE_ELIGIBLE           => in_array($evidence->route(), $policy->eligible_routes(), true),
            ShadowGate::NOT_PRIVILEGED           => !$evidence->is_privileged(),
            ShadowGate::NOT_PROTECTED_AUTOMATION => !($evidence->is_trusted()
                && !($evidence->has_strong_anomaly() && $policy->allows_trusted_anomaly())),
            ShadowGate::NO_FAILURE               => !$evidence->has_store_failed() && !$evidence->has_telemetry_failed(),
            ShadowGate::DURATION_WITHIN_CAP      => $decision->max_duration_seconds() <= $policy->max_duration_seconds(),
            ShadowGate::CIRCUIT_HEALTHY          => $evidence->is_circuit_healthy(),
            ShadowGate::SPECIFIC_AUTHORITY       => $authority->matches($policy, $decision),
        ];

        $failed = [];

        foreach ($gates as $gate => $passed) {
            if (!$passed) {
                $failed[] = $gate;
            }
        }

        $passed_all = ($failed === []);

        $reasons = $decision->reason_codes();
        $reasons[] = $passed_all ? ShadowReason::AUTHORIZATION_PASSED : ShadowReason::AUTHORIZATION_FAILED;

        return ShadowAuthorizationResult::create(
            $passed_all,
            $gates,
            $failed,
            $passed_all ? $decision->action() : ShadowAction::MONITOR,
            ShadowAction::MONITOR,
            $reasons,
            $policy->policy_version(),
            $policy->supported_model_versions(),
            $policy->candidate_revision(),
            $policy->candidate_id(),
            $passed_all
                ? ShadowDuration::from_seconds($decision->max_duration_seconds())
                : ShadowDuration::none()
        );
    }
}
