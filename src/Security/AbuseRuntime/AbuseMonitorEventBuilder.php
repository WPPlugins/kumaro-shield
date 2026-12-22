<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseRuntime;

use Kumaro\Shield\Security\Abuse\AbuseObservation;
use Kumaro\Shield\Security\Abuse\AbuseSignalReason;
use Kumaro\Shield\Security\Abuse\AbuseVersions;
use Kumaro\Shield\Security\Abuse\AutomationClassification;
use Kumaro\Shield\Security\Abuse\ExpectedAutomation;
use Kumaro\Shield\Security\Abuse\FrequencyAssessment;
use Kumaro\Shield\Security\Abuse\FrequencyBands;
use Kumaro\Shield\Security\Abuse\OutcomeClass;
use Kumaro\Shield\Security\Abuse\ProbingAssessment;
use Kumaro\Shield\Security\Abuse\ReputationAssessment;
use Kumaro\Shield\Security\Abuse\ReputationModel;
use Kumaro\Shield\Security\Abuse\RiskAssessment;
use Kumaro\Shield\Security\Abuse\RiskModel;

/**
 * Bounded monitor-mode telemetry decision (M7.8).
 *
 * Pure aggregation only: closed signal codes, the automation
 * class, the risk band, confidences, closed reason codes, model
 * versions, route family, outcome class, trust kind, and
 * completeness flags. No actor key, no address, no path or URL,
 * no query/body values, no cookies, no credentials, no software
 * strings, no email, no username — those are unrepresentable in
 * the inputs and therefore cannot appear in the output.
 *
 * Exactly one decision per call: a stronger bounded intelligence
 * summary supersedes lower-level signal rows (priority below),
 * so the same evidence is never described twice. Quiet
 * legitimate requests decide null: zero telemetry.
 *
 * Severity is conservative by rule: M7 intelligence never
 * produces M2 high or critical telemetry merely because M7 risk
 * is high. At most medium, and only for observed elevated or
 * high risk bands and strong automation shapes; everything else
 * is low.
 */
final class AbuseMonitorEventBuilder
{
    /**
     * Strict per-request primary-event cap.
     */
    public const MAX_M7_PRIMARY_EVENTS_PER_REQUEST = 1;

    /**
     * Maximum distinct signal codes carried per event.
     */
    public const MAX_EVENT_SIGNAL_CODES = 8;

    /**
     * Maximum distinct reason codes carried per event.
     */
    public const MAX_EVENT_REASON_CODES = 8;

    private function __construct()
    {
    }

    /**
     * Decide the single bounded telemetry row for one assessed
     * request, or null when the request is quiet.
     *
     * Priority (first match wins, exactly one row):
     * 1. threshold_observed when risk band is elevated/high, the
     *    automation class is probing/abusive, or any combined
     *    assessment reached high/extreme.
     * 2. null when the evidence is route-leaning only (M7.9
     *    admission): a generic or expected automation class with
     *    zero risk score, zero risk families, and expected (or
     *    thinner) frequency and probing bands. Such rows restate
     *    the route shape on every quiet request without adding
     *    behavioral information; suppressing them keeps
     *    telemetry proportional while state still advances
     *    (admission never changes behavioral state).
     * 3. signal_observed when evidence is notable but sub-strong:
     *    generic automation with any measurement, elevated (not
     *    high) bands, any nonzero risk score, or corroborated
     *    auth/WAF families.
     * 4. null otherwise (quiet request: no row).
     *
     * @param array{burst:FrequencyAssessment,behavior:FrequencyAssessment,combined:FrequencyAssessment,signals:array<int,\Kumaro\Shield\Security\Abuse\AbuseSignal>} $frequency
     * @param array{burst:ProbingAssessment,behavior:ProbingAssessment,combined:ProbingAssessment,signals:array<int,\Kumaro\Shield\Security\Abuse\AbuseSignal>} $probing
     * @param mixed $outcome Closed outcome class.
     * @return array{type:string,severity:string,context:array<string,int|string|bool|array<int,string>>}|null
     */
    public static function decide(
        array $frequency,
        array $probing,
        AutomationClassification $classification,
        RiskAssessment $risk,
        ReputationAssessment $reputation,
        AbuseObservation $observation,
        $outcome,
        ExpectedAutomation $trust
    ): ?array {
        $outcome_class = is_string($outcome) && OutcomeClass::is_valid($outcome)
            ? $outcome
            : OutcomeClass::UNKNOWN;

        $strong = self::is_strong($frequency['combined'], $probing['combined'], $classification, $risk);

        if ($strong) {
            return [
                'type'     => AbuseEventTypes::THRESHOLD_OBSERVED,
                'severity' => self::threshold_severity($classification, $risk),
                'context'  => self::build_context(
                    $frequency,
                    $probing,
                    $classification,
                    $risk,
                    $reputation,
                    $observation,
                    $outcome_class,
                    $trust
                ),
            ];
        }

        if (!self::is_notable($frequency['combined'], $probing['combined'], $classification, $risk)) {
            return null;
        }

        if (self::is_route_leaning_only($frequency['combined'], $probing['combined'], $classification, $risk)) {
            return null;
        }

        return [
            'type'     => AbuseEventTypes::SIGNAL_OBSERVED,
            'severity' => 'low',
            'context'  => self::build_context(
                $frequency,
                $probing,
                $classification,
                $risk,
                $reputation,
                $observation,
                $outcome_class,
                $trust
            ),
        ];
    }

    /**
     * Strong intelligence: an observed band or condition worth a
     * threshold row. Threshold names observation, never response.
     */
    private static function is_strong(
        FrequencyAssessment $frequency,
        ProbingAssessment $probing,
        AutomationClassification $classification,
        RiskAssessment $risk
    ): bool {
        if ($risk->band() === RiskModel::BAND_ELEVATED || $risk->band() === RiskModel::BAND_HIGH) {
            return true;
        }

        if ($classification->class() === AutomationClassification::PROBING_AUTOMATION
            || $classification->class() === AutomationClassification::ABUSIVE_AUTOMATION) {
            return true;
        }

        if ($frequency->state() === FrequencyAssessment::HIGH
            || $frequency->state() === FrequencyAssessment::EXTREME) {
            return true;
        }

        if ($probing->state() === ProbingAssessment::HIGH
            || $probing->state() === ProbingAssessment::EXTREME) {
            return true;
        }

        return false;
    }

    /**
     * Notable intelligence: worth exactly one signal row, but not
     * a threshold row. Anything quieter stays silent.
     */
    private static function is_notable(
        FrequencyAssessment $frequency,
        ProbingAssessment $probing,
        AutomationClassification $classification,
        RiskAssessment $risk
    ): bool {
        if ($classification->class() === AutomationClassification::GENERIC_AUTOMATION
            || $classification->class() === AutomationClassification::EXPECTED_AUTOMATION) {
            return true;
        }

        if ($frequency->state() === FrequencyAssessment::ELEVATED
            || $probing->state() === ProbingAssessment::ELEVATED) {
            return true;
        }

        if ($risk->combined_score() > 0) {
            return true;
        }

        foreach ($risk->families() as $family) {
            if ($family !== '') {
                return true;
            }
        }

        return false;
    }

    /**
     * Route-leaning-only evidence (M7.9 admission gate): a
     * generic or expected automation class with zero measured
     * pace, zero measured structure, zero risk score, and zero
     * risk families. Deterministic on current inputs only — no
     * event history is stored or consulted. Anything with a
     * measurement (elevated bands, scores, families,
     * corroborated classes) is not route-leaning-only and
     * still emits.
     */
    private static function is_route_leaning_only(
        FrequencyAssessment $frequency,
        ProbingAssessment $probing,
        AutomationClassification $classification,
        RiskAssessment $risk
    ): bool {
        if ($classification->class() !== AutomationClassification::GENERIC_AUTOMATION
            && $classification->class() !== AutomationClassification::EXPECTED_AUTOMATION) {
            return false;
        }

        if ($risk->combined_score() !== 0 || count($risk->families()) !== 0) {
            return false;
        }

        if ($frequency->state() !== FrequencyAssessment::EXPECTED
            && $frequency->state() !== FrequencyAssessment::INSUFFICIENT_EVIDENCE) {
            return false;
        }

        if ($probing->state() !== ProbingAssessment::EXPECTED
            && $probing->state() !== ProbingAssessment::INSUFFICIENT_EVIDENCE) {
            return false;
        }

        return true;
    }

    /**
     * Conservative severity: medium at most, and only for
     * elevated/high risk bands and strong automation shapes.
     * M7 high risk never escalates to M2 high or critical.
     *
     * @return string low|medium (M2 severity machine value).
     */
    private static function threshold_severity(
        AutomationClassification $classification,
        RiskAssessment $risk
    ): string {
        if ($risk->band() === RiskModel::BAND_ELEVATED || $risk->band() === RiskModel::BAND_HIGH) {
            return 'medium';
        }

        if ($classification->class() === AutomationClassification::PROBING_AUTOMATION
            || $classification->class() === AutomationClassification::ABUSIVE_AUTOMATION) {
            return 'medium';
        }

        return 'low';
    }

    /**
     * @param array{burst:FrequencyAssessment,behavior:FrequencyAssessment,combined:FrequencyAssessment,signals:array<int,\Kumaro\Shield\Security\Abuse\AbuseSignal>} $frequency
     * @param array{burst:ProbingAssessment,behavior:ProbingAssessment,combined:ProbingAssessment,signals:array<int,\Kumaro\Shield\Security\Abuse\AbuseSignal>} $probing
     * @param mixed $outcome
     * @return array<string,int|string|bool|array<int,string>>
     */
    private static function build_context(
        array $frequency,
        array $probing,
        AutomationClassification $classification,
        RiskAssessment $risk,
        ReputationAssessment $reputation,
        AbuseObservation $observation,
        $outcome,
        ExpectedAutomation $trust
    ): array {
        $outcome_class = is_string($outcome) && OutcomeClass::is_valid($outcome)
            ? $outcome
            : OutcomeClass::UNKNOWN;

        return [
            'route_family'            => $observation->route_family(),
            'method'                  => $observation->method(),
            'outcome_class'           => $outcome_class,
            'signal_codes'            => self::signal_codes($frequency['signals'], $probing['signals']),
            'classification'          => $classification->class(),
            'risk_band'               => $risk->band(),
            'confidence'              => self::driving_confidence($frequency['combined'], $probing['combined'], $classification, $risk),
            'reason_codes'            => self::reason_codes($frequency['combined'], $probing['combined'], $classification, $risk),
            'frequency_model_version' => FrequencyBands::FREQUENCY_MODEL_VERSION,
            'probing_model_version'   => ProbingAssessment::PROBING_MODEL_VERSION,
            'reputation_model_version' => ReputationModel::REPUTATION_MODEL_VERSION,
            'risk_model_version'      => RiskModel::RISK_MODEL_VERSION,
            'state_version'           => AbuseVersions::STATE_VERSION,
            'classifier_version'      => AbuseVersions::CLASSIFIER_VERSION,
            'trust_kind'              => $trust->kind(),
            'authenticated'           => $observation->is_authenticated(),
            'privileged'              => $observation->is_privileged(),
            'reputation_present'      => $reputation->is_present(),
            'state_completeness'      => self::completeness($frequency['combined'], $probing['combined'], $classification, $risk),
            'monitor_mode'            => 'monitor_only',
        ];
    }

    /**
     * Driving confidence: risk first (it folds history plus the
     * current window), then classification, then probing, then
     * frequency. Deterministic; closed low|medium|high.
     *
     * @return string
     */
    private static function driving_confidence(
        FrequencyAssessment $frequency,
        ProbingAssessment $probing,
        AutomationClassification $classification,
        RiskAssessment $risk
    ): string {
        if (count($risk->families()) > 0 || $risk->combined_score() > 0) {
            return $risk->confidence();
        }

        if ($classification->class() !== AutomationClassification::INSUFFICIENT_EVIDENCE) {
            return $classification->confidence();
        }

        $probe_rank = $probing->rank();
        $freq_rank  = $frequency->rank();

        if ($probe_rank >= $freq_rank) {
            return $probing->confidence();
        }

        return $frequency->confidence();
    }

    /**
     * Closed signal codes restating the assessments (signals never
     * add families — they restate), sorted, capped.
     *
     * @param array<int,\Kumaro\Shield\Security\Abuse\AbuseSignal> $frequency_signals
     * @param array<int,\Kumaro\Shield\Security\Abuse\AbuseSignal> $probing_signals
     * @return array<int,string>
     */
    private static function signal_codes(array $frequency_signals, array $probing_signals): array
    {
        $codes = [];

        foreach (array_merge($frequency_signals, $probing_signals) as $signal) {
            $code = $signal->code();

            if (!in_array($code, $codes, true)) {
                $codes[] = $code;
            }
        }

        sort($codes, SORT_STRING);

        return array_slice($codes, 0, self::MAX_EVENT_SIGNAL_CODES);
    }

    /**
     * Closed reason codes merged from every assessment layer,
     * sorted, capped. Duplicate evidence described once.
     *
     * @return array<int,string>
     */
    private static function reason_codes(
        FrequencyAssessment $frequency,
        ProbingAssessment $probing,
        AutomationClassification $classification,
        RiskAssessment $risk
    ): array {
        $reasons = [];

        foreach ([$frequency->reasons(), $probing->reasons(), $classification->reasons(), $risk->reasons()] as $list) {
            foreach ($list as $reason) {
                if ($reason === ''
                    || !AbuseSignalReason::is_valid($reason)
                    || in_array($reason, $reasons, true)) {
                    continue;
                }

                $reasons[] = $reason;
            }
        }

        sort($reasons, SORT_STRING);

        return array_slice($reasons, 0, self::MAX_EVENT_REASON_CODES);
    }

    /**
     * State completeness as a closed token, derived from closed
     * reason codes only (no new plumbing, no payload): degraded
     * markers, saturation markers, both, or complete.
     *
     * @return string
     */
    private static function completeness(
        FrequencyAssessment $frequency,
        ProbingAssessment $probing,
        AutomationClassification $classification,
        RiskAssessment $risk
    ): string {
        $degraded  = $classification->is_degraded() || $risk->is_degraded();
        $saturated = $risk->is_saturated();

        foreach ([$frequency->reasons(), $probing->reasons(), $risk->reasons()] as $list) {
            foreach ($list as $reason) {
                if ($reason === AbuseSignalReason::DEGRADED_STATE
                    || $reason === AbuseSignalReason::DEGRADED_EVIDENCE) {
                    $degraded = true;
                }

                if ($reason === AbuseSignalReason::SATURATED_COUNTER) {
                    $saturated = true;
                }
            }
        }

        if ($degraded && $saturated) {
            return 'degraded_saturated';
        }

        if ($degraded) {
            return 'degraded';
        }

        if ($saturated) {
            return 'saturated';
        }

        return 'complete';
    }
}
