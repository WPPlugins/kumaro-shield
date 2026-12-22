<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\WafRuntime;

use Kumaro\Shield\Security\WafEnforcement\WafBlockResponsePlan;

/**
 * Immutable monitor-mode runtime outcome (M6.5, shadow simulation in M6.8).
 *
 * Describes what one bounded evaluation decided and what it
 * emitted, without carrying evidence itself. The effective
 * action is always allow or monitor — never a block order —
 * so callers cannot mistake monitoring (or shadow
 * simulation) for enforcement.
 */
final class WafRuntimeResult
{
    /**
     * @var string Opaque request ID (or unknown when context never built).
     */
    private $request_id;

    /**
     * @var string Effective monitor action: allow|monitor.
     */
    private $effective_action;

    /**
     * @var int Observations evaluated (0 when evaluation never ran).
     */
    private $observation_count;

    /**
     * @var int Aggregated observed events dispatched (0|1).
     */
    private $observed_events;

    /**
     * @var int Failure diagnostics dispatched (0|1).
     */
    private $failure_events;

    /**
     * @var string|null Closed failure code, or null when no failure occurred.
     */
    private $failure_code;

    /**
     * @var bool True only when an impossible block was downgraded to monitoring.
     */
    private $downgraded_from_block;

    /**
     * @var bool Evaluation integrity when known, false when evaluation never ran.
     */
    private $inspection_complete;

    /**
     * @var bool True when the shadow simulation ran for this request.
     */
    private $shadow_evaluated;

    /**
     * @var bool True when the simulation concluded would-block.
     */
    private $would_block;

    /**
     * @var string|null Closed shadow failure code, or null when shadow never failed.
     */
    private $shadow_failure_code;

    /**
     * @var int Shadow-block events dispatched (0|1).
     */
    private $shadow_events;

    /**
     * @var bool True when controlled enforcement was evaluated.
     */
    private $enforcement_evaluated;

    /**
     * @var bool True when enforcement evaluation concluded should-block.
     */
    private $should_block;

    /**
     * @var WafBlockResponsePlan|null Response plan for eligible outcomes; null otherwise.
     */
    private $enforcement_plan;

    /**
     * @var array<string,mixed>|null Prepared blocked-event
     *     context for the post-commitment hook; null unless a
     *     denial is planned. Dispatch happens only after the
     *     response adapter commits, never before.
     */
    private $blocked_context;

    /**
     * @param array<string,mixed>|null $blocked_context
     */
    private function __construct(
        string $request_id,
        string $effective_action,
        int $observation_count,
        int $observed_events,
        int $failure_events,
        ?string $failure_code,
        bool $downgraded_from_block,
        bool $inspection_complete,
        bool $shadow_evaluated = false,
        bool $would_block = false,
        ?string $shadow_failure_code = null,
        int $shadow_events = 0,
        bool $enforcement_evaluated = false,
        bool $should_block = false,
        ?WafBlockResponsePlan $enforcement_plan = null,
        ?array $blocked_context = null
    ) {
        $this->request_id            = $request_id;
        $this->effective_action      = $effective_action;
        $this->observation_count     = $observation_count;
        $this->observed_events       = $observed_events;
        $this->failure_events        = $failure_events;
        $this->failure_code          = $failure_code;
        $this->downgraded_from_block = $downgraded_from_block;
        $this->inspection_complete   = $inspection_complete;
        $this->shadow_evaluated      = $shadow_evaluated;
        $this->would_block           = $would_block;
        $this->shadow_failure_code   = $shadow_failure_code;
        $this->shadow_events         = $shadow_events;
        $this->enforcement_evaluated = $enforcement_evaluated;
        $this->should_block          = $should_block;
        $this->enforcement_plan      = $enforcement_plan;
        $this->blocked_context       = $blocked_context;
    }

    /**
     * @param array<string,mixed>|null $blocked_context
     *
     * @throws \InvalidArgumentException On malformed results.
     */
    public static function create(
        string $request_id,
        string $effective_action,
        int $observation_count,
        int $observed_events,
        int $failure_events,
        ?string $failure_code,
        bool $downgraded_from_block,
        bool $inspection_complete,
        bool $shadow_evaluated = false,
        bool $would_block = false,
        ?string $shadow_failure_code = null,
        int $shadow_events = 0,
        bool $enforcement_evaluated = false,
        bool $should_block = false,
        ?WafBlockResponsePlan $enforcement_plan = null,
        ?array $blocked_context = null
    ): self {
        if ($request_id === '') {
            throw new \InvalidArgumentException('Runtime result request ID must not be empty.');
        }

        if ($effective_action !== 'allow' && $effective_action !== 'monitor') {
            throw new \InvalidArgumentException('Runtime effective action must be allow or monitor.');
        }

        if ($observation_count < 0) {
            throw new \InvalidArgumentException('Runtime observation count must not be negative.');
        }

        if (($observed_events !== 0 && $observed_events !== 1)
            || ($failure_events !== 0 && $failure_events !== 1)
            || ($shadow_events !== 0 && $shadow_events !== 1)) {
            throw new \InvalidArgumentException('Runtime event counts must be 0 or 1.');
        }

        if ($enforcement_plan !== null && !$should_block) {
            throw new \InvalidArgumentException('Response plans exist only for should-block outcomes.');
        }

        if ($should_block && $enforcement_plan === null) {
            throw new \InvalidArgumentException('Should-block outcomes require a response plan.');
        }

        if ($blocked_context !== null && !$should_block) {
            throw new \InvalidArgumentException('Blocked telemetry exists only for should-block outcomes.');
        }

        if ($should_block && ($blocked_context === null || $blocked_context === [])) {
            throw new \InvalidArgumentException('Should-block outcomes require prepared blocked telemetry.');
        }

        return new self(
            $request_id,
            $effective_action,
            $observation_count,
            $observed_events,
            $failure_events,
            $failure_code,
            $downgraded_from_block,
            $inspection_complete,
            $shadow_evaluated,
            $would_block,
            $shadow_failure_code,
            $shadow_events,
            $enforcement_evaluated,
            $should_block,
            $enforcement_plan,
            $blocked_context
        );
    }

    public function request_id(): string
    {
        return $this->request_id;
    }

    public function effective_action(): string
    {
        return $this->effective_action;
    }

    public function observation_count(): int
    {
        return $this->observation_count;
    }

    public function observed_events(): int
    {
        return $this->observed_events;
    }

    public function failure_events(): int
    {
        return $this->failure_events;
    }

    public function failure_code(): ?string
    {
        return $this->failure_code;
    }

    public function downgraded_from_block(): bool
    {
        return $this->downgraded_from_block;
    }

    public function inspection_complete(): bool
    {
        return $this->inspection_complete;
    }

    public function shadow_evaluated(): bool
    {
        return $this->shadow_evaluated;
    }

    public function would_block(): bool
    {
        return $this->would_block;
    }

    public function shadow_failure_code(): ?string
    {
        return $this->shadow_failure_code;
    }

    public function shadow_events(): int
    {
        return $this->shadow_events;
    }

    public function enforcement_evaluated(): bool
    {
        return $this->enforcement_evaluated;
    }

    public function should_block(): bool
    {
        return $this->should_block;
    }

    public function enforcement_plan(): ?WafBlockResponsePlan
    {
        return $this->enforcement_plan;
    }

    /**
     * Prepared blocked-event context for the post-commitment
     * hook, or null when no denial is planned. Dispatch is
     * only truthful after the response adapter commits.
     *
     * @return array<string,mixed>|null
     */
    public function blocked_context(): ?array
    {
        return $this->blocked_context;
    }

    /**
     * Total security events dispatched for this evaluation (0..3,
     * at most one per channel: observed, failure, shadow).
     */
    public function total_events(): int
    {
        return $this->observed_events + $this->failure_events + $this->shadow_events;
    }
}
