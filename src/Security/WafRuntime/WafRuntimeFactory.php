<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\WafRuntime;

use Kumaro\Shield\Security\Event\SecurityEventDispatcher;
use Kumaro\Shield\Security\Firewall\BuiltinWafRuleRegistry;
use Kumaro\Shield\Security\Firewall\ShadowPolicy;
use Kumaro\Shield\Security\Firewall\WafEnforcementAuthorization;
use Kumaro\Shield\Security\Firewall\WafEnforcementMode;
use Kumaro\Shield\Security\Firewall\WafPolicy;
use Kumaro\Shield\Security\Firewall\WafRuleRegistry;

/**
 * Monitor-only WAF composition root (M6.5).
 *
 * Single place that wires the production runtime: the builtin
 * validation registry plus the monitor-only policy plus the
 * shared M2 dispatcher. Composition allocates objects only —
 * no queries, no reads, no events, no evaluation. The policy
 * here is always monitor-only; any other mode is refused at
 * construction by the runtime itself.
 */
final class WafRuntimeFactory
{
    private function __construct()
    {
    }

    /**
     * The production monitor-only policy instance.
     */
    public static function policy(): WafPolicy
    {
        return WafPolicy::monitor_only();
    }

    /**
     * Compose a production monitor-only runtime over the given
     * shared dispatcher (the M2 pipeline owns persistence).
     */
    public static function create(SecurityEventDispatcher $dispatcher): WafRuntime
    {
        return new WafRuntime(
            BuiltinWafRuleRegistry::defaults(),
            self::policy(),
            $dispatcher
        );
    }

    /**
     * Compose a test runtime with evaluation seams.
     *
     * Seams receive the same signatures as the runtime ports;
     * throwing seams exercise the fail-open matrix without
     * touching globals.
     *
     * @param callable|null $context_factory (array $env): RequestContext.
     * @param callable|null $surface_factory (RequestContext, array): InspectionSurface.
     * @param callable|null $evaluator (RequestContext, InspectionSurface, WafRuleRegistry): WafEvaluationResult.
     * @param callable|null $decider (RequestContext, WafEvaluationResult, WafPolicy): WafDecision.
     * @param callable|null $shadow_evaluator (RequestContext, WafEvaluationResult, ShadowPolicy, WafRuleRegistry): WafShadowResult.
     * @param callable|null $enforcement_evaluator (RequestContext, WafEvaluationResult, WafDecision, WafEnforcementAuthorization, WafEnforcementMode, WafRuleRegistry): WafEnforcementResult.
     */
    public static function create_for_tests(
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
    ): WafRuntime {
        return new WafRuntime(
            BuiltinWafRuleRegistry::defaults(),
            self::policy(),
            $dispatcher,
            $context_factory,
            $surface_factory,
            $evaluator,
            $decider,
            $shadow_policy,
            $shadow_registry,
            $shadow_evaluator,
            $enforcement_mode,
            $enforcement_authorization,
            $enforcement_registry,
            $enforcement_evaluator
        );
    }

    /**
     * Compose a controlled-enforcement runtime (M6.10 test and
     * future-proofing path): the normal monitor pipeline plus
     * dormant-capable enforcement evaluation over an explicit
     * authorization. Production boot never calls this — the
     * default-off path (create/create_with_shadow) carries no
     * mode and no authorization, so nothing can deny.
     */
    public static function create_controlled(
        SecurityEventDispatcher $dispatcher,
        WafEnforcementMode $mode,
        ?WafEnforcementAuthorization $authorization = null,
        ?WafRuleRegistry $enforcement_registry = null
    ): WafRuntime {
        return new WafRuntime(
            BuiltinWafRuleRegistry::defaults(),
            self::policy(),
            $dispatcher,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            $mode,
            $authorization,
            $enforcement_registry,
            null
        );
    }

    /**
     * Compose a shadow-enabled runtime (M6.8 controlled
     * simulation): the normal monitor pipeline plus shadow
     * modeling over an explicit shadow contract and rule
     * source. Production boot never calls this — it stays on
     * the default-off path — so shadow telemetry starts only
     * through explicit local/test configuration.
     */
    public static function create_with_shadow(
        SecurityEventDispatcher $dispatcher,
        ShadowPolicy $shadow_policy,
        ?WafRuleRegistry $shadow_registry = null
    ): WafRuntime {
        return new WafRuntime(
            BuiltinWafRuleRegistry::defaults(),
            self::policy(),
            $dispatcher,
            null,
            null,
            null,
            null,
            $shadow_policy,
            $shadow_registry,
            null
        );
    }
}
