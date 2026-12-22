<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Immutable WAF policy decision (M6.4 foundation).
 *
 * What action the evidence *may* recommend under one policy:
 * allow, monitor, or block. A decision is permission, not
 * enforcement — M6.4 executes nothing, mutates nothing, and
 * wires no response path. OBSERVATION != DECISION is structural:
 * observations live in WafEvaluationResult; this type carries
 * only aggregates (counts, maxima, one reason code) plus the
 * opaque request ID, so detailed evidence is referenced, never
 * copied, and raw payload cannot arrive here by construction.
 * Language stays mechanical: allow/monitor/block plus stable
 * structural reason codes. No verdict vocabulary exists.
 */
final class WafDecision
{
    public const ACTION_ALLOW   = 'allow';
    public const ACTION_MONITOR = 'monitor';
    public const ACTION_BLOCK   = 'block';

    public const REASON_NO_OBSERVATIONS              = 'no_observations';
    public const REASON_MONITOR_ONLY_POLICY          = 'monitor_only_policy';
    public const REASON_MONITOR_OBSERVATIONS         = 'monitor_observations';
    public const REASON_MONITOR_INCOMPLETE_INSPECTION = 'monitor_incomplete_inspection';
    public const REASON_BLOCK_HIGH_CONFIDENCE_EVIDENCE = 'block_high_confidence_evidence';
    public const REASON_MONITOR_FALSE_POSITIVE_RISK  = 'monitor_false_positive_risk';
    public const REASON_MONITOR_CONTEXT_ADJUSTMENT   = 'monitor_context_adjustment';
    public const REASON_MONITOR_RULE_NOT_BLOCK_CAPABLE = 'monitor_rule_not_block_capable';
    public const REASON_ALLOW_DISABLED               = 'allow_disabled';

    /**
     * @var array<int,string>
     */
    private const ACTIONS = [
        self::ACTION_ALLOW,
        self::ACTION_MONITOR,
        self::ACTION_BLOCK,
    ];

    /**
     * @var array<int,string>
     */
    private const REASONS = [
        self::REASON_NO_OBSERVATIONS,
        self::REASON_MONITOR_ONLY_POLICY,
        self::REASON_MONITOR_OBSERVATIONS,
        self::REASON_MONITOR_INCOMPLETE_INSPECTION,
        self::REASON_BLOCK_HIGH_CONFIDENCE_EVIDENCE,
        self::REASON_MONITOR_FALSE_POSITIVE_RISK,
        self::REASON_MONITOR_CONTEXT_ADJUSTMENT,
        self::REASON_MONITOR_RULE_NOT_BLOCK_CAPABLE,
        self::REASON_ALLOW_DISABLED,
    ];

    /**
     * @var string
     */
    private $request_id;

    /**
     * @var string
     */
    private $action;

    /**
     * @var string
     */
    private $policy_mode;

    /**
     * @var int
     */
    private $policy_version;

    /**
     * @var int
     */
    private $observation_count;

    /**
     * @var string Highest severity present, or '' when none.
     */
    private $highest_severity;

    /**
     * @var string Highest confidence present, or '' when none.
     */
    private $highest_confidence;

    /**
     * @var string
     */
    private $decision_reason_code;

    /**
     * @var bool Decision-level evaluation integrity: complete
     *     inspection with no truncation and no rule failures.
     */
    private $inspection_complete;

    /**
     * @var bool True only when a context downgrade actually
     *     changed the outcome (an otherwise-blockable
     *     observation was refused for context reasons).
     */
    private $context_adjusted;

    private function __construct(
        string $request_id,
        string $action,
        string $policy_mode,
        int $policy_version,
        int $observation_count,
        string $highest_severity,
        string $highest_confidence,
        string $decision_reason_code,
        bool $inspection_complete,
        bool $context_adjusted
    ) {
        $this->request_id         = $request_id;
        $this->action             = $action;
        $this->policy_mode        = $policy_mode;
        $this->policy_version     = $policy_version;
        $this->observation_count  = $observation_count;
        $this->highest_severity   = $highest_severity;
        $this->highest_confidence = $highest_confidence;
        $this->decision_reason_code = $decision_reason_code;
        $this->inspection_complete = $inspection_complete;
        $this->context_adjusted   = $context_adjusted;
    }

    /**
     * @throws \InvalidArgumentException On malformed decisions.
     */
    public static function create(
        string $request_id,
        string $action,
        string $policy_mode,
        int $policy_version,
        int $observation_count,
        string $highest_severity,
        string $highest_confidence,
        string $decision_reason_code,
        bool $inspection_complete,
        bool $context_adjusted
    ): self {
        if ($request_id === '' || strlen($request_id) > FirewallBounds::MAX_REQUEST_ID_LENGTH) {
            throw new \InvalidArgumentException('Decision request ID is invalid.');
        }

        if (!in_array($action, self::ACTIONS, true)) {
            throw new \InvalidArgumentException('Invalid decision action.');
        }

        if (!WafPolicyMode::is_valid($policy_mode)) {
            throw new \InvalidArgumentException('Invalid decision policy mode.');
        }

        if ($policy_version < 1) {
            throw new \InvalidArgumentException('Decision policy version must be positive.');
        }

        if ($observation_count < 0) {
            throw new \InvalidArgumentException('Decision observation count must not be negative.');
        }

        if ($highest_severity !== ''
            && $highest_severity !== WafRule::SEVERITY_HIGH
            && $highest_severity !== WafRule::SEVERITY_MEDIUM
            && $highest_severity !== WafRule::SEVERITY_LOW) {
            throw new \InvalidArgumentException('Invalid decision severity aggregate.');
        }

        if ($highest_confidence !== ''
            && $highest_confidence !== WafRule::CONFIDENCE_HIGH
            && $highest_confidence !== WafRule::CONFIDENCE_MEDIUM
            && $highest_confidence !== WafRule::CONFIDENCE_LOW) {
            throw new \InvalidArgumentException('Invalid decision confidence aggregate.');
        }

        if (!in_array($decision_reason_code, self::REASONS, true)) {
            throw new \InvalidArgumentException('Invalid decision reason code.');
        }

        return new self(
            $request_id,
            $action,
            $policy_mode,
            $policy_version,
            $observation_count,
            $highest_severity,
            $highest_confidence,
            $decision_reason_code,
            $inspection_complete,
            $context_adjusted
        );
    }

    public function request_id(): string
    {
        return $this->request_id;
    }

    public function action(): string
    {
        return $this->action;
    }

    public function policy_mode(): string
    {
        return $this->policy_mode;
    }

    public function policy_version(): int
    {
        return $this->policy_version;
    }

    public function observation_count(): int
    {
        return $this->observation_count;
    }

    public function highest_severity(): string
    {
        return $this->highest_severity;
    }

    public function highest_confidence(): string
    {
        return $this->highest_confidence;
    }

    public function decision_reason_code(): string
    {
        return $this->decision_reason_code;
    }

    public function inspection_complete(): bool
    {
        return $this->inspection_complete;
    }

    public function context_adjusted(): bool
    {
        return $this->context_adjusted;
    }

    /**
     * Secret-free serialization: identifiers, codes, counts,
     * maxima, flags. No observations copied, no payload.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'request_id'          => $this->request_id,
            'action'              => $this->action,
            'policy_mode'         => $this->policy_mode,
            'policy_version'      => $this->policy_version,
            'observation_count'   => $this->observation_count,
            'highest_severity'    => $this->highest_severity,
            'highest_confidence'  => $this->highest_confidence,
            'decision_reason_code' => $this->decision_reason_code,
            'inspection_complete' => $this->inspection_complete,
            'context_adjusted'    => $this->context_adjusted,
        ];
    }
}
