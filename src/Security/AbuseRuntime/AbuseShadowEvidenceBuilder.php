<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseRuntime;

use Kumaro\Shield\Security\Abuse\AbuseObservation;
use Kumaro\Shield\Security\Abuse\AbuseSignalReason;
use Kumaro\Shield\Security\Abuse\AutomationClassification;
use Kumaro\Shield\Security\Abuse\ExpectedAutomation;
use Kumaro\Shield\Security\Abuse\FrequencyAssessment;
use Kumaro\Shield\Security\Abuse\ProbingAssessment;
use Kumaro\Shield\Security\Abuse\ReputationAssessment;
use Kumaro\Shield\Security\Abuse\RiskAssessment;
use Kumaro\Shield\Security\AbuseShadow\ShadowEvidence;
use Kumaro\Shield\Security\AbuseShadow\ShadowModelVersions;
use Kumaro\Shield\Security\AbuseShadow\ShadowPolicy;

/**
 * Pure monitor-to-shadow evidence adapter (M7.12).
 *
 * Consumes the already-computed M7 monitor artifacts for one
 * request — frequency assessment, structural probing
 * assessment, automation classification, reputation/risk
 * assessments, observation, and trust — and shapes the
 * bounded ShadowEvidence the seventeen-gate authorizer
 * reads. No store read, no store write, no snapshot, no
 * recomputation of any M7.4–M7.7 model, no clock, no I/O:
 * the inputs ARE the intelligence, and this class only
 * restates them in the closed shadow vocabulary.
 *
 * Mapping (documented, deterministic):
 * - actor_known: the caller resolved a known actor.
 * - frequency/probing states: the combined assessments.
 * - classification/risk band/score/families/confidence:
 *   the already-computed classification and risk objects
 *   (families = classification families; risk_families =
 *   risk families; confidence = risk confidence).
 * - route/auth/privilege/trust: the observation plus the
 *   server-side trust marker (never request-derived trust).
 * - strong_anomaly: trusted input with a strong
 *   (probing/abusive) class — observable, never
 *   self-asserted.
 * - nat_ambiguous: anonymous with multiple independent
 *   families (conservative: shared-IP uncertainty never
 *   authorizes unless explicitly reviewed).
 * - state_degraded/saturated: classifier/risk degraded
 *   flags plus degraded/saturated reason markers.
 * - state_complete: store worked and state is neither
 *   degraded nor saturated (quiet-but-complete evidence
 *   still denies via families/condition gates, which is
 *   the informative denial for future candidate design).
 * - store_failed: risk degraded (in this runtime the only
 *   degraded-risk producer is store-level trouble:
 *   failure, cap refusal, or corrupt state).
 * - telemetry_failed: the monitor dispatch for this
 *   request failed (fail-closed: trouble never
 *   authorizes).
 * - global_enabled: the synthetic value from the internal
 *   config (false by default; true only for an explicit
 *   synthetic all-pass grant).
 * - emergency_disable_active: false (the WordPress seam
 *   short-circuits before any runtime exists when the
 *   literal-true disable constant is set, so any evidence
 *   built here was assessed with the disable clear).
 * - circuit_healthy: true (no M7 circuit breaker exists;
 *   healthy by absence).
 * - model_versions: exact current lineage; policy_version:
 *   the synthetic policy under review (so the version
 *   gates pass exactly when lineage matches, and any
 *   drift fails precisely its own gate).
 */
final class AbuseShadowEvidenceBuilder
{
    private function __construct()
    {
    }

    /**
     * @return ShadowEvidence Bounded hypothetical input built
     *     solely from the given monitor artifacts.
     */
    public static function from_monitor(
        bool $actor_known,
        FrequencyAssessment $frequency,
        ProbingAssessment $probing,
        AutomationClassification $classification,
        RiskAssessment $risk,
        ReputationAssessment $reputation,
        AbuseObservation $observation,
        ExpectedAutomation $trust,
        bool $telemetry_failed,
        ShadowPolicy $policy,
        bool $global_enabled
    ): ShadowEvidence {
        unset($reputation);

        $families      = $classification->families();
        $risk_families = $risk->families();

        $degraded  = self::is_degraded($frequency, $probing, $classification, $risk);
        $saturated = self::is_saturated($frequency, $probing, $risk);

        $store_failed = $risk->is_degraded();

        $state_complete = !$store_failed && !$degraded && !$saturated;

        $authenticated = $observation->is_authenticated();

        $nat_ambiguous = !$authenticated && count($families) >= 2;

        $strong_anomaly = $trust->is_trusted()
            && ($classification->class() === AutomationClassification::PROBING_AUTOMATION
                || $classification->class() === AutomationClassification::ABUSIVE_AUTOMATION);

        return ShadowEvidence::from_parts(
            $actor_known,
            $state_complete,
            $degraded,
            $saturated,
            $store_failed,
            $telemetry_failed,
            true,
            $global_enabled,
            false,
            $frequency->state(),
            $probing->state(),
            $classification->class(),
            $risk->band(),
            $risk->combined_score(),
            $families,
            $risk_families,
            $risk->confidence(),
            $observation->route_family(),
            $observation->is_authenticated(),
            $observation->is_privileged(),
            $trust->kind(),
            $strong_anomaly,
            $nat_ambiguous,
            ShadowModelVersions::current(),
            $policy->policy_version()
        );
    }

    private static function is_degraded(
        FrequencyAssessment $frequency,
        ProbingAssessment $probing,
        AutomationClassification $classification,
        RiskAssessment $risk
    ): bool {
        if ($classification->is_degraded() || $risk->is_degraded()) {
            return true;
        }

        foreach ([$frequency->reasons(), $probing->reasons(), $classification->reasons(), $risk->reasons()] as $list) {
            foreach ($list as $reason) {
                if ($reason === AbuseSignalReason::DEGRADED_STATE
                    || $reason === AbuseSignalReason::DEGRADED_EVIDENCE) {
                    return true;
                }
            }
        }

        return false;
    }

    private static function is_saturated(
        FrequencyAssessment $frequency,
        ProbingAssessment $probing,
        RiskAssessment $risk
    ): bool {
        if ($risk->is_saturated()) {
            return true;
        }

        foreach ([$frequency->reasons(), $probing->reasons(), $risk->reasons()] as $list) {
            foreach ($list as $reason) {
                if ($reason === AbuseSignalReason::SATURATED_COUNTER) {
                    return true;
                }
            }
        }

        return false;
    }
}
