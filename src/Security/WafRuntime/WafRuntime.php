<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\WafRuntime;

use Kumaro\Shield\Security\Event\SecurityEvent;
use Kumaro\Shield\Security\Event\SecurityEventDispatcher;
use Kumaro\Shield\Security\Event\SecurityEventType;
use Kumaro\Shield\Security\Event\Severity;
use Kumaro\Shield\Security\Firewall\InspectionSurface;
use Kumaro\Shield\Security\Firewall\InspectionSurfaceProvider;
use Kumaro\Shield\Security\Firewall\RequestContext;
use Kumaro\Shield\Security\Firewall\RequestContextFactory;
use Kumaro\Shield\Security\Firewall\RouteClass;
use Kumaro\Shield\Security\Firewall\ShadowPolicy;
use Kumaro\Shield\Security\Firewall\WafDecision;
use Kumaro\Shield\Security\Firewall\WafDecisionEngine;
use Kumaro\Shield\Security\Firewall\WafEnforcementAuthorization;
use Kumaro\Shield\Security\Firewall\WafEnforcementEvaluator;
use Kumaro\Shield\Security\Firewall\WafEnforcementMode;
use Kumaro\Shield\Security\Firewall\WafEnforcementResult;
use Kumaro\Shield\Security\Firewall\WafEvaluationResult;
use Kumaro\Shield\Security\Firewall\WafEvaluator;
use Kumaro\Shield\Security\Firewall\WafEventTypes;
use Kumaro\Shield\Security\Firewall\WafMonitorEventBuilder;
use Kumaro\Shield\Security\Firewall\WafPolicy;
use Kumaro\Shield\Security\Firewall\WafPolicyMode;
use Kumaro\Shield\Security\Firewall\WafRuleRegistry;
use Kumaro\Shield\Security\Firewall\WafShadowEvaluator;
use Kumaro\Shield\Security\Firewall\WafShadowResult;
use Kumaro\Shield\Security\WafEnforcement\WafBlockResponsePlan;

/**
 * Monitor-only WAF runtime orchestrator (M6.5, shadow simulation in M6.8).
 *
 * One narrow job: turn already-snapshotted typed inputs into a
 * monitor-only decision plus at most one primary bounded event,
 * without ever denying or mutating the request. The pipeline is
 * fixed:
 *
 *   bounded context -> bounded surface -> builtin rules ->
 *   monitor-only policy -> decision -> bounded monitoring
 *   output -> request continues normally.
 *
 * Shadow simulation (M6.8, default off) optionally models what
 * a future enforcement chain would have decided, consuming the
 * same single evaluation — never a second rule scan. A
 * would-block conclusion replaces the observed event with one
 * bounded shadow event; the request still continues normally.
 * Shadow failures never affect the monitor path.
 *
 * Fail-open by construction: every stage is contained, and no
 * throwable escapes handle_request(). A failure records a
 * closed machine code, emits at most one bounded failure
 * diagnostic, and returns an allow-leaning result so the
 * request proceeds. An impossible block (regression or bad
 * seam) is never honored: it is downgraded to monitoring
 * with a bounded diagnostic and the request continues.
 *
 * This class performs no response writing, no redirects, no
 * option or transient handling, no remote calls, no filesystem
 * work, and no scanner invocation. It reads no request globals
 * directly: callers pass the adapter snapshot arrays in.
 */
final class WafRuntime
{
    /**
     * Trusted event source identifier (M2 source rules).
     */
    public const EVENT_SOURCE = 'waf_runtime';

    /**
     * @var WafRuleRegistry
     */
    private $registry;

    /**
     * @var WafPolicy Always monitor-only in production use.
     */
    private $policy;

    /**
     * @var SecurityEventDispatcher
     */
    private $dispatcher;

    /**
     * @var callable|null Factory seam: (array $env): RequestContext.
     */
    private $context_factory;

    /**
     * @var callable|null Surface seam: (RequestContext $c, array $i): InspectionSurface.
     */
    private $surface_factory;

    /**
     * @var callable|null Evaluator seam.
     */
    private $evaluator;

    /**
     * @var callable|null Decider seam.
     */
    private $decider;

    /**
     * @var ShadowPolicy|null Null (the default) means shadow simulation off.
     */
    private $shadow_policy;

    /**
     * @var WafRuleRegistry|null Shadow rule source; null reuses the main registry.
     */
    private $shadow_registry;

    /**
     * @var callable|null Shadow seam.
     */
    private $shadow_evaluator;

    /**
     * @var WafEnforcementMode|null Null (the default) means enforcement off.
     */
    private $enforcement_mode;

    /**
     * @var WafEnforcementAuthorization|null Explicit authority; null authorizes nothing.
     */
    private $enforcement_authorization;

    /**
     * @var WafRuleRegistry|null Enforcement metadata source; null reuses the main registry.
     */
    private $enforcement_registry;

    /**
     * @var callable|null Enforcement seam.
     */
    private $enforcement_evaluator;

    /**
     * @var int Evaluations performed by this instance (0|1 by guard).
     */
    private $evaluations = 0;

    /**
     * @var WafRuntimeResult|null Cached outcome for the one-run guard.
     */
    private $cached_result;

    /**
     * @param callable|null $context_factory (array $env): RequestContext.
     * @param callable|null $surface_factory (RequestContext $c, array $inputs): InspectionSurface.
     * @param callable|null $evaluator (RequestContext, InspectionSurface, WafRuleRegistry): WafEvaluationResult.
     * @param callable|null $decider (RequestContext, WafEvaluationResult, WafPolicy): WafDecision.
     * @param ShadowPolicy|null $shadow_policy Null (default) keeps shadow simulation off.
     * @param WafRuleRegistry|null $shadow_registry Shadow rule source; null reuses the main registry.
     * @param callable|null $shadow_evaluator (RequestContext, WafEvaluationResult, ShadowPolicy, WafRuleRegistry): WafShadowResult.
     * @param WafEnforcementMode|null $enforcement_mode Null (default) means enforcement off.
     * @param WafEnforcementAuthorization|null $enforcement_authorization Explicit authority; null authorizes nothing.
     * @param WafRuleRegistry|null $enforcement_registry Enforcement metadata source; null reuses the main registry.
     * @param callable|null $enforcement_evaluator (RequestContext, WafEvaluationResult, WafDecision, WafEnforcementAuthorization, WafEnforcementMode, WafRuleRegistry): WafEnforcementResult.
     *
     * @throws \InvalidArgumentException When the policy is not monitor-only.
     */
    public function __construct(
        WafRuleRegistry $registry,
        WafPolicy $policy,
        SecurityEventDispatcher $dispatcher,
        ?callable $context_factory = null,
        ?callable $surface_factory = null,
        ?callable $evaluator = null,
        ?callable $decider = null,
        ?ShadowPolicy $shadow_policy = null,
        ?WafRuleRegistry $shadow_registry = null,
        ?callable $shadow_evaluator = null,
        ?WafEnforcementMode $enforcement_mode = null,
        ?WafEnforcementAuthorization $enforcement_authorization = null,
        ?WafRuleRegistry $enforcement_registry = null,
        ?callable $enforcement_evaluator = null
    ) {
        if ($policy->mode() !== WafPolicyMode::MONITOR_ONLY) {
            throw new \InvalidArgumentException('WAF runtime requires a monitor-only policy.');
        }

        $this->registry                 = $registry;
        $this->policy                   = $policy;
        $this->dispatcher               = $dispatcher;
        $this->context_factory          = $context_factory;
        $this->surface_factory          = $surface_factory;
        $this->evaluator                = $evaluator;
        $this->decider                  = $decider;
        $this->shadow_policy            = $shadow_policy;
        $this->shadow_registry          = $shadow_registry;
        $this->shadow_evaluator         = $shadow_evaluator;
        $this->enforcement_mode         = $enforcement_mode;
        $this->enforcement_authorization = $enforcement_authorization;
        $this->enforcement_registry     = $enforcement_registry;
        $this->enforcement_evaluator    = $enforcement_evaluator;
    }

    public function policy_mode(): string
    {
        return $this->policy->mode();
    }

    public function shadow_enabled(): bool
    {
        return $this->shadow_policy !== null && $this->shadow_policy->is_enabled();
    }

    public function evaluation_count(): int
    {
        return $this->evaluations;
    }

    /**
     * Evaluate one snapshotted request in monitor mode.
     *
     * Never throws, never denies, never mutates inputs. Input
     * arrays are read by value; request globals are never
     * touched here (the adapter owns that boundary).
     *
     * @param array<string,mixed> $env Factory-ready snapshot (adapter output).
     * @param array<string,mixed> $surface_inputs Explicit surface arrays (get/post/headers/json_raw).
     * @param string|null $route_override Optional resolved route from the WP layer.
     *     Null keeps the factory base class. Webhook is never accepted here;
     *     that class needs explicit trusted-registration metadata.
     */
    public function handle_request(array $env, array $surface_inputs, ?string $route_override = null): WafRuntimeResult
    {
        if ($this->cached_result instanceof WafRuntimeResult) {
            return $this->cached_result;
        }

        try {
            $result = $this->evaluate_once($env, $surface_inputs, $route_override);
        } catch (\Throwable $failure) {
            unset($failure);

            error_log('Kumaro Shield: WAF monitor evaluation failed; request unaffected.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; exception unset, request unaffected); WAF monitor/enforcement failures fail open visibly, never silently.

            $result = WafRuntimeResult::create(
                'unknown',
                'allow',
                0,
                0,
                0,
                WafMonitorEventBuilder::FAILURE_DECISION,
                false,
                false
            );
        }

        $this->evaluations   = 1;
        $this->cached_result = $result;

        return $result;
    }

    /**
     * @param array<string,mixed> $env
     * @param array<string,mixed> $surface_inputs
     */
    private function evaluate_once(array $env, array $surface_inputs, ?string $route_override = null): WafRuntimeResult
    {
        try {
            $context = $this->build_context($env);

            if (is_string($route_override)
                && RouteClass::is_valid($route_override)
                && $route_override !== RouteClass::WEBHOOK) {
                $context = $context->with_route_class($route_override);
            }
        } catch (\Throwable $failure) {
            unset($failure);

            $this->emit_failure('unknown', WafMonitorEventBuilder::FAILURE_CONTEXT_BUILD, RouteClass::OTHER);

            error_log('Kumaro Shield: WAF monitor evaluation failed; request unaffected.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; exception unset, request unaffected); WAF monitor/enforcement failures fail open visibly, never silently.

            return WafRuntimeResult::create(
                'unknown',
                'allow',
                0,
                0,
                1,
                WafMonitorEventBuilder::FAILURE_CONTEXT_BUILD,
                false,
                false
            );
        }

        try {
            $surface = $this->build_surface($context, $surface_inputs);
        } catch (\Throwable $failure) {
            unset($failure);

            $this->emit_failure(
                $context->request_id()->value(),
                WafMonitorEventBuilder::FAILURE_SURFACE_BUILD,
                $context->route_class()
            );

            error_log('Kumaro Shield: WAF monitor evaluation failed; request unaffected.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; exception unset, request unaffected); WAF monitor/enforcement failures fail open visibly, never silently.

            return WafRuntimeResult::create(
                $context->request_id()->value(),
                'allow',
                0,
                0,
                1,
                WafMonitorEventBuilder::FAILURE_SURFACE_BUILD,
                false,
                false
            );
        }

        try {
            $evaluation = $this->run_evaluator($context, $surface);
        } catch (\Throwable $failure) {
            unset($failure);

            $this->emit_failure(
                $context->request_id()->value(),
                WafMonitorEventBuilder::FAILURE_EVALUATION,
                $context->route_class()
            );

            error_log('Kumaro Shield: WAF monitor evaluation failed; request unaffected.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; exception unset, request unaffected); WAF monitor/enforcement failures fail open visibly, never silently.

            return WafRuntimeResult::create(
                $context->request_id()->value(),
                'allow',
                0,
                0,
                1,
                WafMonitorEventBuilder::FAILURE_EVALUATION,
                false,
                false
            );
        }

        // Shadow simulation consumes the same single evaluation —
        // never a second rule scan — and stays fully independent:
        // its failure only records a code, never disturbs the
        // monitor path below.
        $shadow         = null;
        $shadow_failure = null;

        if ($this->shadow_policy !== null && $this->shadow_policy->is_enabled()) {
            try {
                $shadow = $this->evaluate_shadow($context, $evaluation);
            } catch (\Throwable $failure) {
                unset($failure);

                $shadow_failure = WafShadowEvaluator::FAILURE_CODE;

                error_log('Kumaro Shield: WAF shadow evaluation failed; monitor path unaffected.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; exception unset, request unaffected); WAF monitor/enforcement failures fail open visibly, never silently.
            }
        }

        try {
            $decision = $this->run_decider($context, $evaluation);
        } catch (\Throwable $failure) {
            unset($failure);

            $this->emit_failure(
                $context->request_id()->value(),
                WafMonitorEventBuilder::FAILURE_DECISION,
                $context->route_class()
            );

            error_log('Kumaro Shield: WAF monitor evaluation failed; request unaffected.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; exception unset, request unaffected); WAF monitor/enforcement failures fail open visibly, never silently.

            return WafRuntimeResult::create(
                $context->request_id()->value(),
                'allow',
                $evaluation->observation_count(),
                0,
                1,
                WafMonitorEventBuilder::FAILURE_DECISION,
                false,
                false,
                $shadow !== null,
                $shadow !== null && $shadow->would_block(),
                $shadow_failure
            );
        }

        if ($decision->action() === WafDecision::ACTION_BLOCK) {
            return $this->handle_unexpected_block($context, $evaluation, $decision, $shadow, $shadow_failure);
        }

        // Controlled enforcement evaluation (M6.10, dormant by
        // default): consumes the same single evaluation and
        // decision, builds a response plan when eligible, and
        // executes nothing. Production composition leaves mode
        // off (and usually authorization absent), so this stage
        // costs two null checks there. Any failure fails open
        // to the monitor outcome below.
        $enforcement      = null;
        $enforcement_plan = null;

        if ($this->enforcement_mode !== null
            && $this->enforcement_mode->is_controlled()
            && $this->enforcement_authorization !== null) {
            try {
                $enforcement = $this->run_enforcement($context, $evaluation, $decision);

                if ($enforcement->should_block()) {
                    $enforcement_plan = WafBlockResponsePlan::from_result($enforcement, $context);
                }
            } catch (\Throwable $failure) {
                unset($failure);

                $enforcement      = null;
                $enforcement_plan = null;

                error_log('Kumaro Shield: WAF enforcement evaluation failed; request unaffected.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; exception unset, request unaffected); WAF monitor/enforcement failures fail open visibly, never silently.
            }
        }

        $enforcement_evaluated = $enforcement !== null;
        $should_block          = $enforcement !== null && $enforcement->should_block();

        if ($should_block && $enforcement_plan !== null) {
            // Enforcement-positive path (M6.11): monitor and
            // shadow telemetry stay silent so the forthcoming
            // blocked row is the single primary event. The
            // prepared context travels in the result for the
            // post-commitment hook; nothing is dispatched here
            // because no denial has executed yet.
            $blocked_context = WafMonitorEventBuilder::build_blocked_context(
                $context,
                $enforcement,
                $enforcement_plan->status_code()
            );

            return WafRuntimeResult::create(
                $context->request_id()->value(),
                'monitor',
                $evaluation->observation_count(),
                0,
                0,
                null,
                false,
                $evaluation->inspection_complete(),
                $shadow !== null,
                false,
                $shadow_failure,
                0,
                true,
                true,
                $enforcement_plan,
                $blocked_context
            );
        }

        if ($shadow !== null && $shadow->would_block()) {
            return $this->handle_shadow_block(
                $context,
                $evaluation,
                $decision,
                $shadow,
                $shadow_failure,
                $enforcement_evaluated,
                $should_block,
                $enforcement_plan
            );
        }

        if (!WafMonitorEventBuilder::should_emit_observed($evaluation)) {
            $effective = $decision->action() === WafDecision::ACTION_MONITOR ? 'monitor' : 'allow';

            return WafRuntimeResult::create(
                $context->request_id()->value(),
                $effective,
                $evaluation->observation_count(),
                0,
                0,
                null,
                false,
                $evaluation->inspection_complete(),
                $shadow !== null,
                false,
                $shadow_failure,
                0,
                $enforcement_evaluated,
                $should_block,
                $enforcement_plan
            );
        }

        $dispatched = $this->emit_observed($context, $evaluation, $decision);

        if (!$dispatched) {
            return WafRuntimeResult::create(
                $context->request_id()->value(),
                'monitor',
                $evaluation->observation_count(),
                0,
                1,
                WafMonitorEventBuilder::FAILURE_EVENT_DISPATCH,
                false,
                $evaluation->inspection_complete(),
                $shadow !== null,
                false,
                $shadow_failure,
                0,
                $enforcement_evaluated,
                $should_block,
                $enforcement_plan
            );
        }

        return WafRuntimeResult::create(
            $context->request_id()->value(),
            'monitor',
            $evaluation->observation_count(),
            1,
            0,
            null,
            false,
            $evaluation->inspection_complete(),
            $shadow !== null,
            false,
            $shadow_failure,
            0,
            $enforcement_evaluated,
            $should_block,
            $enforcement_plan
        );
    }

    /**
     * Shadow telemetry path: a would-block conclusion replaces
     * the observed event with one bounded shadow event, keeping
     * exactly one primary WAF event per request. The request
     * still continues normally. When shadow persistence itself
     * fails, the evidence falls back to the observed channel
     * rather than being lost.
     */
    private function handle_shadow_block(
        RequestContext $context,
        WafEvaluationResult $evaluation,
        WafDecision $decision,
        WafShadowResult $shadow,
        ?string $shadow_failure,
        bool $enforcement_evaluated,
        bool $should_block,
        ?WafBlockResponsePlan $enforcement_plan
    ): WafRuntimeResult {
        if ($this->emit_shadow($context, $shadow)) {
            return WafRuntimeResult::create(
                $context->request_id()->value(),
                'monitor',
                $evaluation->observation_count(),
                0,
                0,
                null,
                false,
                $evaluation->inspection_complete(),
                true,
                true,
                $shadow_failure,
                1,
                $enforcement_evaluated,
                $should_block,
                $enforcement_plan
            );
        }

        $observed = $this->emit_observed($context, $evaluation, $decision) ? 1 : 0;

        return WafRuntimeResult::create(
            $context->request_id()->value(),
            'monitor',
            $evaluation->observation_count(),
            $observed,
            $observed === 0 ? 1 : 0,
            $observed === 0 ? WafMonitorEventBuilder::FAILURE_EVENT_DISPATCH : null,
            false,
            $evaluation->inspection_complete(),
            true,
            true,
            $shadow_failure,
            0,
            $enforcement_evaluated,
            $should_block,
            $enforcement_plan
        );
    }

    /**
     * Safety path for an impossible block: never honor it.
     * Downgrade to monitoring, record a bounded diagnostic,
     * still emit the aggregated evidence as an observed event,
     * and let the request continue.
     */
    private function handle_unexpected_block(
        RequestContext $context,
        WafEvaluationResult $evaluation,
        WafDecision $decision,
        ?WafShadowResult $shadow,
        ?string $shadow_failure
    ): WafRuntimeResult {
        error_log('Kumaro Shield: unexpected WAF block decision downgraded to monitoring; request unaffected.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; exception unset, request unaffected); WAF monitor/enforcement failures fail open visibly, never silently.

        $this->emit_failure(
            $context->request_id()->value(),
            WafMonitorEventBuilder::FAILURE_UNEXPECTED_BLOCK,
            $context->route_class()
        );

        $downgraded = WafDecision::create(
            $decision->request_id(),
            WafDecision::ACTION_MONITOR,
            $decision->policy_mode(),
            $decision->policy_version(),
            $decision->observation_count(),
            $decision->highest_severity(),
            $decision->highest_confidence(),
            WafDecision::REASON_MONITOR_OBSERVATIONS,
            $decision->inspection_complete(),
            false
        );

        $observed = 0;

        if (WafMonitorEventBuilder::should_emit_observed($evaluation)) {
            if ($this->emit_observed($context, $evaluation, $downgraded)) {
                $observed = 1;
            }
        }

        return WafRuntimeResult::create(
            $context->request_id()->value(),
            'monitor',
            $evaluation->observation_count(),
            $observed,
            1,
            WafMonitorEventBuilder::FAILURE_UNEXPECTED_BLOCK,
            true,
            $evaluation->inspection_complete(),
            $shadow !== null,
            $shadow !== null && $shadow->would_block(),
            $shadow_failure
        );
    }

    /**
     * Run the shadow simulation against the same evaluation the
     * monitor path uses. No second rule scan, no second body or
     * query processing — the evaluator ran exactly once above.
     *
     * @throws \RuntimeException When a seam returns the wrong type.
     */
    private function evaluate_shadow(
        RequestContext $context,
        WafEvaluationResult $evaluation
    ): WafShadowResult {
        $policy = $this->shadow_policy;

        if ($policy === null) {
            throw new \RuntimeException('Shadow evaluation requires a shadow policy.');
        }

        $registry = $this->shadow_registry !== null ? $this->shadow_registry : $this->registry;

        if ($this->shadow_evaluator !== null) {
            $result = call_user_func($this->shadow_evaluator, $context, $evaluation, $policy, $registry);

            if (!($result instanceof WafShadowResult)) {
                throw new \RuntimeException('Shadow evaluator must return a WafShadowResult.');
            }

            return $result;
        }

        return WafShadowEvaluator::evaluate($context, $evaluation, $policy, $registry);
    }

    /**
     * @param array<string,mixed> $env
     */
    private function build_context(array $env): RequestContext
    {
        if ($this->context_factory !== null) {
            $context = call_user_func($this->context_factory, $env);

            if (!($context instanceof RequestContext)) {
                throw new \RuntimeException('Context factory must return a RequestContext.');
            }

            return $context;
        }

        return RequestContextFactory::from_env($env);
    }

    /**
     * @param array<string,mixed> $surface_inputs
     */
    private function build_surface(RequestContext $context, array $surface_inputs): InspectionSurface
    {
        if ($this->surface_factory !== null) {
            $surface = call_user_func($this->surface_factory, $context, $surface_inputs);

            if (!($surface instanceof InspectionSurface)) {
                throw new \RuntimeException('Surface factory must return an InspectionSurface.');
            }

            return $surface;
        }

        return InspectionSurfaceProvider::from_inputs($context, $surface_inputs);
    }

    private function run_evaluator(RequestContext $context, InspectionSurface $surface): WafEvaluationResult
    {
        if ($this->evaluator !== null) {
            $result = call_user_func($this->evaluator, $context, $surface, $this->registry);

            if (!($result instanceof WafEvaluationResult)) {
                throw new \RuntimeException('Evaluator must return a WafEvaluationResult.');
            }

            return $result;
        }

        return WafEvaluator::evaluate($context, $surface, $this->registry);
    }

    private function run_decider(RequestContext $context, WafEvaluationResult $evaluation): WafDecision
    {
        if ($this->decider !== null) {
            $decision = call_user_func($this->decider, $context, $evaluation, $this->policy);

            if (!($decision instanceof WafDecision)) {
                throw new \RuntimeException('Decider must return a WafDecision.');
            }

            return $decision;
        }

        return WafDecisionEngine::decide($context, $evaluation, $this->policy, $this->registry);
    }

    /**
     * Run controlled enforcement evaluation against the same
     * evaluation and decision the monitor path uses. No second
     * rule scan, no second body or query processing. The
     * caller guarantees controlled mode plus an explicit
     * authorization before invoking; anything else returns
     * null (dormant) without work.
     *
     * @throws \RuntimeException When a seam returns the wrong type.
     */
    private function run_enforcement(
        RequestContext $context,
        WafEvaluationResult $evaluation,
        WafDecision $decision
    ): WafEnforcementResult {
        $mode          = $this->enforcement_mode;
        $authorization = $this->enforcement_authorization;

        if ($mode === null || $authorization === null) {
            throw new \RuntimeException('Enforcement evaluation requires mode and authorization.');
        }

        $registry = $this->enforcement_registry !== null ? $this->enforcement_registry : $this->registry;

        if ($this->enforcement_evaluator !== null) {
            $result = call_user_func(
                $this->enforcement_evaluator,
                $context,
                $evaluation,
                $decision,
                $authorization,
                $mode,
                $registry
            );

            if (!($result instanceof WafEnforcementResult)) {
                throw new \RuntimeException('Enforcement evaluator must return a WafEnforcementResult.');
            }

            return $result;
        }

        return WafEnforcementEvaluator::evaluate($context, $evaluation, $decision, $authorization, $mode, $registry);
    }

    /**
     * Emit the single aggregated observed event. Returns true on
     * success, false when dispatch itself failed (fail-open with
     * a bounded diagnostic instead of a throw).
     */
    private function emit_observed(
        RequestContext $context,
        WafEvaluationResult $evaluation,
        WafDecision $decision
    ): bool {
        try {
            $event_context = WafMonitorEventBuilder::build_observed_context($context, $evaluation, $decision);
            $severity_text = WafMonitorEventBuilder::observed_severity_value($decision);

            $event = SecurityEvent::create(
                new SecurityEventType(WafEventTypes::OBSERVED),
                $severity_text === 'medium' ? Severity::medium() : Severity::low(),
                self::EVENT_SOURCE,
                $event_context
            );

            $this->dispatcher->dispatch($event);

            return true;
        } catch (\Throwable $failure) {
            unset($failure);

            error_log('Kumaro Shield: WAF event dispatch failed; request unaffected.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; exception unset, request unaffected); WAF monitor/enforcement failures fail open visibly, never silently.

            return false;
        }
    }

    /**
     * Emit the single shadow-block simulation event. Returns true
     * on success, false when dispatch itself failed (the caller
     * falls back to the observed channel rather than losing the
     * evidence).
     */
    private function emit_shadow(
        RequestContext $context,
        WafShadowResult $shadow
    ): bool {
        try {
            $event_context = WafMonitorEventBuilder::build_shadow_context($context, $shadow);
            $severity_text = WafMonitorEventBuilder::shadow_severity_value($shadow->highest_severity());

            $event = SecurityEvent::create(
                new SecurityEventType(WafEventTypes::SHADOW_BLOCK),
                $severity_text === 'medium' ? Severity::medium() : Severity::low(),
                self::EVENT_SOURCE,
                $event_context
            );

            $this->dispatcher->dispatch($event);

            return true;
        } catch (\Throwable $failure) {
            unset($failure);

            error_log('Kumaro Shield: WAF event dispatch failed; request unaffected.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; exception unset, request unaffected); WAF monitor/enforcement failures fail open visibly, never silently.

            return false;
        }
    }

    /**
     * Emit one bounded failure diagnostic. Dispatch trouble here
     * also fails open to a log line only — never a throw, never
     * a recursive event.
     */
    private function emit_failure(string $request_id, string $failure_code, string $route_class): void
    {
        try {
            $event = SecurityEvent::create(
                new SecurityEventType(WafEventTypes::RUNTIME_FAILED),
                Severity::low(),
                self::EVENT_SOURCE,
                WafMonitorEventBuilder::build_failure_context($request_id, $failure_code, $route_class)
            );

            $this->dispatcher->dispatch($event);
        } catch (\Throwable $failure) {
            unset($failure);

            error_log('Kumaro Shield: WAF event dispatch failed; request unaffected.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; exception unset, request unaffected); WAF monitor/enforcement failures fail open visibly, never silently.
        }
    }

    /**
     * Default registry accessor for composition diagnostics.
     *
     * @return array<int,string>
     */
    public function rule_ids(): array
    {
        return $this->registry->rule_ids();
    }
}
