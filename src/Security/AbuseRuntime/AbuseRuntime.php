<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseRuntime;

use Kumaro\Shield\Security\Abuse\AbuseStateStore;
use Kumaro\Shield\Security\Abuse\AbuseWindow;
use Kumaro\Shield\Security\Abuse\ActorKey;
use Kumaro\Shield\Security\Abuse\AutomationClassifier;
use Kumaro\Shield\Security\Abuse\AutomationEvidence;
use Kumaro\Shield\Security\Abuse\ExpectedAutomation;
use Kumaro\Shield\Security\Abuse\FrequencyIntelligence;
use Kumaro\Shield\Security\Abuse\OutcomeClass;
use Kumaro\Shield\Security\Abuse\ProbingCorroboration;
use Kumaro\Shield\Security\Abuse\ProbingIntelligence;
use Kumaro\Shield\Security\Abuse\ReputationIntelligence;
use Kumaro\Shield\Security\Abuse\ReputationModel;
use Kumaro\Shield\Security\AbuseShadow\M7ShadowResult;
use Kumaro\Shield\Security\AbuseShadow\ShadowAuthority;
use Kumaro\Shield\Security\AbuseShadow\ShadowAuthorization;
use Kumaro\Shield\Security\AbuseShadow\ShadowAuthorizationResult;
use Kumaro\Shield\Security\AbuseShadow\ShadowMode;
use Kumaro\Shield\Security\AbuseShadow\ShadowModelVersions;
use Kumaro\Shield\Security\AbuseShadow\ShadowPolicy;
use Kumaro\Shield\Security\Event\SecurityEvent;
use Kumaro\Shield\Security\Event\SecurityEventDispatcher;
use Kumaro\Shield\Security\Event\SecurityEventType;
use Kumaro\Shield\Security\Event\Severity;

/**
 * Monitor-only behavioral runtime orchestrator (M7.8) with an
 * explicit internal shadow-validation path (M7.12).
 *
 * The first and only production composition of the isolated M7.2–M7.7
 * intelligence inside the WordPress request lifecycle:
 *
 *   M3 ClientAddress -> ActorIdentity -> AbuseObservation
 *   -> bounded behavioral state (M7.3 store, reused)
 *   -> M7.4 Frequency -> M7.5 Probing
 *   -> M7.6 Automation Classification -> M7.7 Reputation/Risk
 *   -> bounded monitor telemetry (M2 pipeline, reused)
 *   -> optional internal shadow evaluation (M7.12, OFF by default)
 *   -> request continues unchanged.
 *
 * Core law, enforced by construction:
 *
 *   OBSERVATION != SIGNAL != STATE != CLASSIFICATION
 *   != REPUTATION != RISK != ENFORCEMENT
 *   SHADOW_RESULT != ENFORCEMENT
 *   WOULD_RESTRICT != RESTRICT
 *   M7_SHADOW_EFFECTIVE_ACTION = MONITOR
 *
 * There is no enforcement stage here: no denial, no response change,
 * no delay, no interactive proof, no remote call, no AI. The only outward
 * effects are at most one bounded M2 monitor row plus at most one
 * bounded M2 shadow row per request, and neither ever alters
 * the request.
 *
 * Shadow defaults to OFF: default requests execute zero shadow
 * evaluation and emit zero shadow events beyond a trivial
 * branch. Internal validation opts in only through explicit
 * PHP construction (create_with_shadow()), never through any
 * setting, option, request field, header, cookie, environment
 * variable, constant, or client-controlled switch.
 *
 * Fail-open by construction: handle_request() never throws. Unknown
 * actors perform zero store calls and yield quiet results; store,
 * telemetry, and unexpected failures all degrade toward less
 * intelligence, never toward less availability. Shadow failure
 * is isolated separately: a shadow exception never disturbs
 * monitor intelligence, and monitor failure before valid
 * artifacts yields a fail-closed shadow denial (never a
 * synthesized pass).
 *
 * This class touches no WordPress API, no superglobal, and no body
 * stream: callers pass already-bounded scalars in. Request-lifecycle
 * binding (hooks, outcome reads, identity resolution) lives in
 * AbuseWordPressIntegration, never here.
 */
final class AbuseRuntime
{
    /**
     * Trusted event source identifier (M2 source rules).
     */
    public const EVENT_SOURCE = 'abuse_runtime';

    /**
     * @var AbuseStateStore Operation-counted store (budgets observable).
     */
    private $store;

    /**
     * @var AbuseStateStore Raw injected store (kept for parity checks).
     */
    private $inner_store;

    /**
     * @var SecurityEventDispatcher
     */
    private $dispatcher;

    /**
     * @var AbuseRuntimeResult|null Cached outcome for the one-run guard.
     */
    private $cached_result;

    /**
     * @var int Evaluations performed by this instance (0|1 by guard).
     */
    private $evaluations = 0;

    /**
     * @var AbuseShadowConfig Explicit internal shadow package (OFF by default).
     */
    private $shadow_config;

    /**
     * @var M7ShadowResult|null Last shadow outcome (null when shadow OFF).
     */
    private $shadow_result;

    /**
     * @var int Shadow evaluations attempted (0|1 by guard; 0 when OFF).
     */
    private $shadow_evaluations = 0;

    /**
     * @var int Shadow policy recommendations executed (0|1; 0 when OFF or quiet).
     */
    private $shadow_policy_calls = 0;

    /**
     * @var int Shadow seventeen-gate authorizations executed (0|1; 0 when OFF or quiet).
     */
    private $shadow_authorization_calls = 0;

    /**
     * @var int Shadow telemetry rows dispatched (0|1 by the shadow cap).
     */
    private $shadow_events = 0;

    /**
     * @var bool True when shadow telemetry was admission-worthy but dispatch failed.
     */
    private $shadow_telemetry_failed = false;

    public function __construct(
        AbuseStateStore $store,
        SecurityEventDispatcher $dispatcher
    ) {
        $counted = new CountingAbuseStateStore($store);

        $this->inner_store = $store;
        $this->store       = $counted;
        $this->dispatcher  = $dispatcher;

        $this->shadow_config = AbuseShadowConfig::disabled();
    }

    /**
     * Explicit internal/test composition seam for shadow
     * validation (M7.12). The ONLY way to enable the
     * INTERNAL_SHADOW path: hand a synthetic policy plus
     * its candidate-specific authority to this factory in
     * PHP. No setting, option, request field, header,
     * cookie, environment variable, constant, or
     * client-controlled switch can reach it — production
     * code paths construct AbuseRuntime directly and stay
     * OFF by construction.
     *
     * @param bool $global_enabled Synthetic global gate value
     *     (false by default; true only for an explicit
     *     synthetic all-pass grant).
     */
    public static function create_with_shadow(
        AbuseStateStore $store,
        SecurityEventDispatcher $dispatcher,
        ShadowPolicy $policy,
        ShadowAuthority $authority,
        bool $global_enabled = false
    ): self {
        $runtime = new self($store, $dispatcher);

        $runtime->shadow_config = AbuseShadowConfig::create_internal($policy, $authority, $global_enabled);

        return $runtime;
    }

    public function evaluation_count(): int
    {
        return $this->evaluations;
    }

    /**
     * Closed shadow mode for this instance (OFF by default;
     * INTERNAL_SHADOW only via create_with_shadow()).
     */
    public function shadow_mode(): string
    {
        return $this->shadow_config->mode();
    }

    /**
     * Shadow evaluations attempted (0|1 by the one-run
     * guard; 0 whenever shadow is OFF).
     */
    public function shadow_evaluation_count(): int
    {
        return $this->shadow_evaluations;
    }

    /**
     * Shadow policy recommendations executed (0|1; 0 when
     * OFF or when monitor yielded no valid artifacts).
     */
    public function shadow_policy_call_count(): int
    {
        return $this->shadow_policy_calls;
    }

    /**
     * Shadow seventeen-gate authorizations executed (0|1;
     * 0 when OFF or when monitor yielded no valid
     * artifacts). Always the exact M7.11 implementation —
     * never a second engine.
     */
    public function shadow_authorization_call_count(): int
    {
        return $this->shadow_authorization_calls;
    }

    /**
     * Shadow telemetry rows dispatched (0|1 by the shadow
     * cap; 0 whenever shadow is OFF).
     */
    public function shadow_event_count(): int
    {
        return $this->shadow_events;
    }

    /**
     * Last shadow outcome, or null when shadow is OFF
     * (default production composition emits nothing).
     */
    public function last_shadow_result(): ?M7ShadowResult
    {
        return $this->shadow_result;
    }

    /**
     * Shadow persistent state reads: always zero (existing
     * assessment artifacts are reused, never reread).
     */
    public function shadow_state_reads(): int
    {
        return 0;
    }

    /**
     * Shadow persistent state writes: always zero
     * (existing monitor state writes remain unchanged).
     */
    public function shadow_state_writes(): int
    {
        return 0;
    }

    public function shadow_telemetry_failed(): bool
    {
        return $this->shadow_telemetry_failed;
    }

    /**
     * Observe one bounded request and assess it end to end.
     *
     * Never throws, never denies, never mutates inputs. All arguments
     * are already-bounded scalars or closed value objects; raw
     * payload, addresses, paths, and user agents are unrepresentable.
     *
     * @param ActorKey|null $actor Null for unknown actors: zero store
     *     calls, quiet result, no telemetry.
     * @param mixed $route_family Untrusted candidate; coerced downstream.
     * @param mixed $method Untrusted candidate; normalized downstream.
     * @param mixed $outcome Closed outcome class; unrecognized values
     *     degrade to UNKNOWN (never fabricated, never an error).
     * @param array{observation_present:bool,highest_severity:string|null,highest_confidence:string|null,categories:array<int,string>}|null $m6_summary Bounded M6
     *     summary from the in-request WAF seam, or null when absent.
     * @param array{auth_failure_observed:bool}|null $m3_summary Bounded M3
     *     summary from existing login-attempt state, or null when absent.
     */
    public function handle_request(
        ?ActorKey $actor,
        $route_family,
        $method,
        bool $authenticated,
        bool $privileged,
        $outcome,
        ?array $m6_summary,
        ?array $m3_summary,
        ?ExpectedAutomation $trust,
        int $now
    ): AbuseRuntimeResult {
        if ($this->cached_result instanceof AbuseRuntimeResult) {
            return $this->cached_result;
        }

        try {
            $result = $this->evaluate_once(
                $actor,
                $route_family,
                $method,
                $authenticated,
                $privileged,
                $outcome,
                $m6_summary,
                $m3_summary,
                $trust,
                $now
            );
        } catch (\Throwable $failure) {
            unset($failure);

            error_log('Kumaro Shield: abuse monitor evaluation failed; request unaffected.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; exception unset, request unaffected); abuse-monitor failures must stay visible, never silent.

            $result = AbuseRuntimeResult::quiet('unknown', 'other');

            $this->record_shadow_failure();
        }

        $this->evaluations   = 1;
        $this->cached_result = $result;

        return $result;
    }

    /**
     * @param array{observation_present:bool,highest_severity:string|null,highest_confidence:string|null,categories:array<int,string>}|null $m6_summary
     * @param array{auth_failure_observed:bool}|null $m3_summary
     */
    /**
     * @param ActorKey|null $actor Null for unknown actors.
     * @param mixed $route_family Untrusted candidate; coerced downstream.
     * @param mixed $method Untrusted candidate; normalized downstream.
     * @param mixed $outcome Closed outcome class; unrecognized values degrade to UNKNOWN.
     * @param array{observation_present:bool,highest_severity:string|null,highest_confidence:string|null,categories:array<int,string>}|null $m6_summary
     * @param array{auth_failure_observed:bool}|null $m3_summary
     */
    private function evaluate_once(
        ?ActorKey $actor,
        $route_family,
        $method,
        bool $authenticated,
        bool $privileged,
        $outcome,
        ?array $m6_summary,
        ?array $m3_summary,
        ?ExpectedAutomation $trust,
        int $now
    ): AbuseRuntimeResult {
        $outcome_class = is_string($outcome) && OutcomeClass::is_valid($outcome)
            ? $outcome
            : OutcomeClass::UNKNOWN;

        $trust_value = $trust === null ? ExpectedAutomation::none() : $trust;

        // Unknown actors: zero store calls by construction. The
        // intelligences below would already degrade, but the
        // short-circuit states the guarantee explicitly and keeps
        // the budget exactly zero. Shadow, when enabled, records
        // a fail-closed monitor-only outcome: unknown actors
        // never produce would-restrict authorization.
        if ($actor === null) {
            $this->record_shadow_failure();

            return AbuseRuntimeResult::quiet($outcome_class, $this->safe_route($route_family));
        }

        try {
            AbuseWindow::assert_sane_timestamp($now);
        } catch (\InvalidArgumentException $skew) {
            unset($skew);

            $this->record_shadow_failure();

            return AbuseRuntimeResult::quiet($outcome_class, $this->safe_route($route_family));
        }

        $observation = \Kumaro\Shield\Security\Abuse\AbuseObservation::create(
            $actor,
            $now,
            $route_family,
            $method,
            $authenticated,
            $privileged,
            $m6_summary,
            $m3_summary
        );

        $route = $observation->route_family();

        $frequency = new FrequencyIntelligence(
            $this->store,
            self::window_ttl(AbuseWindow::BURST, $now),
            self::window_ttl(AbuseWindow::BEHAVIOR, $now)
        );

        $frequency_result = $frequency->observe($actor, $route, $authenticated, $privileged, $now);

        $probing = new ProbingIntelligence(
            $this->store,
            self::window_ttl(AbuseWindow::BURST, $now),
            self::window_ttl(AbuseWindow::BEHAVIOR, $now)
        );

        // The boosted combination folds M7.4 pace into M7.5
        // structure for the automation view; reputation must read
        // the structural combination instead (double-count guard),
        // recomputed here purely — no second store pass.
        $probing_result = $probing->observe(
            $actor,
            $route,
            $outcome_class,
            $authenticated,
            $privileged,
            $now,
            $frequency_result['burst'],
            $frequency_result['behavior']
        );

        $structural_probing = ProbingCorroboration::combine(
            $probing_result['burst'],
            $probing_result['behavior']
        );

        $classification = AutomationClassifier::classify(
            AutomationEvidence::from_parts(
                $frequency_result['combined'],
                $probing_result['combined'],
                $observation,
                $trust_value,
                false,
                false
            )
        );

        $reputation = new ReputationIntelligence($this->store, ReputationModel::WINDOW_SECONDS);

        $reputation_result = $reputation->observe(
            $actor,
            $frequency_result['combined'],
            $structural_probing,
            $observation,
            $trust_value,
            $now
        );

        $decision = AbuseMonitorEventBuilder::decide(
            $frequency_result,
            $probing_result,
            $classification,
            $reputation_result['risk'],
            $reputation_result['reputation'],
            $observation,
            $outcome_class,
            $trust_value
        );

        $events_dispatched = 0;
        $event_type        = null;
        $telemetry_failed  = false;

        if ($decision !== null) {
            $event_type = $decision['type'];

            if ($this->emit($decision)) {
                $events_dispatched = 1;
            } else {
                $telemetry_failed = true;
            }
        }

        /** @var CountingAbuseStateStore $counted */
        $counted = $this->store;

        $monitor_result = AbuseRuntimeResult::create(
            true,
            $outcome_class,
            $route,
            $classification->class(),
            $reputation_result['risk']->band(),
            $reputation_result['risk']->combined_score(),
            $counted->reads(),
            $counted->writes(),
            $events_dispatched,
            $event_type,
            $telemetry_failed
        );

        // Shadow is strictly downstream of monitor intelligence:
        // it reuses the already-computed assessments above, adds
        // zero store reads/writes, and never disturbs the monitor
        // result. A shadow exception is isolated separately so
        // monitor processing always completes first.
        $this->evaluate_shadow(
            $frequency_result['combined'],
            $structural_probing,
            $classification,
            $reputation_result['risk'],
            $reputation_result['reputation'],
            $observation,
            $trust_value,
            $telemetry_failed
        );

        return $monitor_result;
    }

    /**
     * Downstream internal shadow evaluation (M7.12). No-op
     * beyond a trivial branch when shadow is OFF: zero
     * evaluator calls, zero authorization calls, zero
     * events, null shadow result. When enabled, builds
     * bounded evidence from the already-computed monitor
     * artifacts, runs the exact M7.11 seventeen-gate
     * authorizer once, shapes the immutable M7ShadowResult
     * (effective MONITOR always), and emits at most one
     * bounded shadow row on admission. Never throws past
     * the caller: trouble resolves to a fail-closed
     * monitor-only shadow outcome with the monitor result
     * untouched.
     *
     * @param \Kumaro\Shield\Security\Abuse\FrequencyAssessment $frequency Already-computed combined assessment.
     * @param \Kumaro\Shield\Security\Abuse\ProbingAssessment $probing Already-computed structural assessment.
     * @param \Kumaro\Shield\Security\Abuse\AutomationClassification $classification Already-computed class.
     * @param \Kumaro\Shield\Security\Abuse\RiskAssessment $risk Already-computed risk.
     * @param \Kumaro\Shield\Security\Abuse\ReputationAssessment $reputation Already-computed reputation.
     */
    private function evaluate_shadow(
        $frequency,
        $probing,
        $classification,
        $risk,
        $reputation,
        \Kumaro\Shield\Security\Abuse\AbuseObservation $observation,
        ExpectedAutomation $trust,
        bool $telemetry_failed
    ): void {
        if (!$this->shadow_config->is_enabled()) {
            return;
        }

        $policy    = $this->shadow_config->policy();
        $authority = $this->shadow_config->authority();

        if (!($policy instanceof ShadowPolicy) || !($authority instanceof ShadowAuthority)) {
            $this->record_shadow_failure();

            return;
        }

        $this->shadow_evaluations = 1;

        try {
            $evidence = AbuseShadowEvidenceBuilder::from_monitor(
                true,
                $frequency,
                $probing,
                $classification,
                $risk,
                $reputation,
                $observation,
                $trust,
                $telemetry_failed,
                $policy,
                $this->shadow_config->is_global_enabled()
            );

            $decision = $policy->recommend($evidence);

            $this->shadow_policy_calls = 1;

            $authorization = ShadowAuthorization::authorize($policy, $authority, $evidence, $decision);

            $this->shadow_authorization_calls = 1;

            $shadow = M7ShadowResult::from_authorization($authorization, ShadowMode::INTERNAL_SHADOW);

            $this->shadow_result = $shadow;

            $shadow_decision = AbuseShadowEventBuilder::decide($shadow);

            if ($shadow_decision === null) {
                return;
            }

            if ($this->emit_shadow($shadow_decision)) {
                $this->shadow_events = 1;
            } else {
                $this->shadow_telemetry_failed = true;
            }
        } catch (\Throwable $failure) {
            unset($failure);

            error_log('Kumaro Shield: abuse shadow evaluation failed; request unaffected.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; exception unset, request unaffected); abuse-monitor failures must stay visible, never silent.

            $this->record_shadow_error($policy);
        }
    }

    /**
     * Fail-closed shadow outcome for paths without valid
     * monitor artifacts (unknown actor, skewed clock,
     * monitor exception): restrictive authorization NO,
     * would MONITOR, effective MONITOR, no event, no
     * synthesized evidence. No-op when shadow is OFF.
     */
    private function record_shadow_failure(): void
    {
        if (!$this->shadow_config->is_enabled()) {
            return;
        }

        $policy = $this->shadow_config->policy();

        if (!($policy instanceof ShadowPolicy)) {
            return;
        }

        $this->shadow_evaluations = 1;

        $this->record_shadow_error($policy);
    }

    private function record_shadow_error(ShadowPolicy $policy): void
    {
        try {
            $error = ShadowAuthorizationResult::evaluation_error(
                $policy->policy_version(),
                $policy->supported_model_versions(),
                $policy->candidate_revision(),
                $policy->candidate_id()
            );

            $this->shadow_result = M7ShadowResult::from_authorization($error, ShadowMode::INTERNAL_SHADOW);
        } catch (\Throwable $failure) {
            unset($failure);

            try {
                $fallback = ShadowAuthorizationResult::evaluation_error(
                    1,
                    ShadowModelVersions::current(),
                    1,
                    'unknown'
                );

                $this->shadow_result = M7ShadowResult::from_authorization($fallback, ShadowMode::INTERNAL_SHADOW);
            } catch (\Throwable $ignored) {
                unset($ignored);

                $this->shadow_result = null;
            }
        }
    }

    /**
     * Dispatch the single bounded shadow row. Returns true
     * on success, false when dispatch itself failed
     * (fail-open with a bounded log line only — never a
     * throw, never a retry, never a recursive event, never
     * any effect on monitor state or the request).
     *
     * @param array{type:string,severity:string,context:array<string,int|string|bool|array<int,string>>} $decision
     */
    private function emit_shadow(array $decision): bool
    {
        try {
            $event = SecurityEvent::create(
                new SecurityEventType($decision['type']),
                Severity::low(),
                self::EVENT_SOURCE,
                $decision['context']
            );

            $this->dispatcher->dispatch($event);

            return true;
        } catch (\Throwable $failure) {
            unset($failure);

            error_log('Kumaro Shield: abuse shadow event dispatch failed; request unaffected.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; exception unset, request unaffected); abuse-monitor failures must stay visible, never silent.

            return false;
        }
    }

    /**
     * Canonical M7.3 caller TTL policy: expiry anchors to the
     * deterministic bucket (bucket_end - now + window duration)
     * instead of sliding with activity.
     */
    public static function window_ttl(string $window, int $now): int
    {
        $bucket   = AbuseWindow::bucket_id($now, $window);
        $end      = AbuseWindow::bucket_end($bucket, $window);
        $duration = AbuseWindow::duration($window);

        $ttl = ($end - $now) + $duration;

        return $ttl < 1 ? 1 : $ttl;
    }

    /**
     * @param mixed $route_family
     */
    private function safe_route($route_family): string
    {
        return \Kumaro\Shield\Security\Firewall\RouteClass::coerce($route_family);
    }

    /**
     * Dispatch the single bounded telemetry row. Returns true on
     * success, false when dispatch itself failed (fail-open with a
     * bounded log line only — never a throw, never a retry, never
     * a recursive event).
     *
     * @param array{type:string,severity:string,context:array<string,int|string|bool|array<int,string>>} $decision
     */
    private function emit(array $decision): bool
    {
        try {
            $severity = $decision['severity'] === Severity::MEDIUM
                ? Severity::medium()
                : Severity::low();

            $event = SecurityEvent::create(
                new SecurityEventType($decision['type']),
                $severity,
                self::EVENT_SOURCE,
                $decision['context']
            );

            $this->dispatcher->dispatch($event);

            return true;
        } catch (\Throwable $failure) {
            unset($failure);

            error_log('Kumaro Shield: abuse event dispatch failed; request unaffected.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; exception unset, request unaffected); abuse-monitor failures must stay visible, never silent.

            return false;
        }
    }

    /**
     * Keep static analysis honest about the wrapped store.
     */
    public function inner_store(): AbuseStateStore
    {
        return $this->inner_store;
    }
}
