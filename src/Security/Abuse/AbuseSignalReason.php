<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Closed signal reason-code vocabulary (M7.2).
 *
 * Generic non-payload tokens only: a reason explains which
 * structural condition fired, never what the request
 * contained. No raw evidence snippets may ever appear here —
 * reason codes are enumerable, bounded, and safe to persist
 * and emit.
 */
final class AbuseSignalReason
{
    public const HIGH_RATE            = 'high_rate';
    public const BURST_SPIKE          = 'burst_spike';
    public const SUSTAINED_RATE       = 'sustained_rate';
    public const ROUTE_SPREAD         = 'route_spread';
    public const ERROR_SPIKE          = 'error_spike';
    public const AUTH_FAILURES        = 'auth_failures';
    public const WAF_OBSERVATIONS     = 'waf_observations';
    public const ENUMERATION_SEQUENCE = 'enumeration_sequence';
    public const PROBING_404_PATTERN  = 'probing_404_pattern';
    public const TIMING_REGULARITY    = 'timing_regularity';
    public const SHAPE_REPETITION     = 'shape_repetition';
    public const METHOD_MISMATCH      = 'method_mismatch';
    public const UNKNOWN_ROUTE        = 'unknown_route';
    public const UNKNOWN_METHOD       = 'unknown_method';

    /**
     * M7.4 frequency-intelligence reasons (additive; the M7.2 set
     * is unchanged). Generic non-payload tokens describing which
     * frequency band or evidence condition fired — never what any
     * request contained, never a verdict.
     */
    public const FREQUENCY_ELEVATED    = 'frequency_elevated';
    public const FREQUENCY_HIGH       = 'frequency_high';
    public const BURST_ELEVATED       = 'burst_elevated';
    public const BURST_HIGH           = 'burst_high';
    public const MULTI_WINDOW         = 'multi_window_frequency';
    public const PARTIAL_WINDOW       = 'partial_window';
    public const SATURATED_COUNTER    = 'saturated_counter';

    /**
     * M7.5 probing-intelligence reasons (additive; earlier sets
     * unchanged). Structural tokens only: which missing or
     * diversity band fired, whether dimensions corroborated —
     * never payload, never verdict.
     */
    public const MISSING_ELEVATED      = 'missing_resource_elevated';
    public const MISSING_HIGH          = 'missing_resource_high';
    public const DIVERSITY_ELEVATED    = 'route_diversity_elevated';
    public const DIVERSITY_HIGH        = 'route_diversity_high';
    public const MULTI_SIGNAL          = 'enumeration_multi_signal';
    public const REPETITIVE_MISSING    = 'repetitive_missing_resource';
    public const DEGRADED_STATE        = 'degraded_state';

    /**
     * M7.6 automation-classification reasons (additive; earlier
     * sets unchanged). Which evidence families contributed and
     * in what combination — descriptive trail only, never a
     * verdict and never authority.
     */
    public const FREQUENCY_ONLY        = 'frequency_only';
    public const PROBING_ONLY          = 'probing_only';
    public const MULTI_DIMENSION       = 'multi_dimension_automation';
    public const EXPECTED_CONTEXT      = 'expected_automation_context';
    public const INTERACTIVE_CONTEXT   = 'interactive_context';
    public const AUTH_CORROBORATION    = 'auth_pattern_corroboration';
    public const WAF_CORROBORATION     = 'waf_pattern_corroboration';
    public const DEGRADED_EVIDENCE     = 'degraded_evidence';
    public const NAT_AMBIGUITY         = 'nat_ambiguity';
    public const AUTOMATION_CONTEXT    = 'automation_context';
    public const PRIVILEGED_CONTEXT    = 'privileged_context';

    /**
     * M7.7 reputation/risk-intelligence reasons (additive;
     * earlier sets unchanged). Which historical evidence
     * family contributed to a reputation/risk result, plus
     * lifecycle markers (reinforcement vs decay). Family
     * codes fire only when that family's decayed level is
     * nonzero; lifecycle codes describe history age. Never
     * payload, never verdict, never authority.
     */
    public const FREQUENCY_HISTORY     = 'frequency_history';
    public const PROBING_HISTORY       = 'probing_history';
    public const AUTH_HISTORY          = 'auth_history';
    public const WAF_HISTORY           = 'waf_history';
    public const MULTI_FAMILY_HISTORY  = 'multi_family_history';
    public const RECENT_REINFORCEMENT  = 'recent_reinforcement';
    public const DECAYED_HISTORY       = 'decayed_history';

    public const MAX_REASONS = 8;

    /**
     * @var array<int,string>
     */
    private const ALL = [
        self::HIGH_RATE,
        self::BURST_SPIKE,
        self::SUSTAINED_RATE,
        self::ROUTE_SPREAD,
        self::ERROR_SPIKE,
        self::AUTH_FAILURES,
        self::WAF_OBSERVATIONS,
        self::ENUMERATION_SEQUENCE,
        self::PROBING_404_PATTERN,
        self::TIMING_REGULARITY,
        self::SHAPE_REPETITION,
        self::METHOD_MISMATCH,
        self::UNKNOWN_ROUTE,
        self::UNKNOWN_METHOD,
        self::FREQUENCY_ELEVATED,
        self::FREQUENCY_HIGH,
        self::BURST_ELEVATED,
        self::BURST_HIGH,
        self::MULTI_WINDOW,
        self::PARTIAL_WINDOW,
        self::SATURATED_COUNTER,
        self::MISSING_ELEVATED,
        self::MISSING_HIGH,
        self::DIVERSITY_ELEVATED,
        self::DIVERSITY_HIGH,
        self::MULTI_SIGNAL,
        self::REPETITIVE_MISSING,
        self::DEGRADED_STATE,
        self::FREQUENCY_ONLY,
        self::PROBING_ONLY,
        self::MULTI_DIMENSION,
        self::EXPECTED_CONTEXT,
        self::INTERACTIVE_CONTEXT,
        self::AUTH_CORROBORATION,
        self::WAF_CORROBORATION,
        self::DEGRADED_EVIDENCE,
        self::NAT_AMBIGUITY,
        self::AUTOMATION_CONTEXT,
        self::PRIVILEGED_CONTEXT,
        self::FREQUENCY_HISTORY,
        self::PROBING_HISTORY,
        self::AUTH_HISTORY,
        self::WAF_HISTORY,
        self::MULTI_FAMILY_HISTORY,
        self::RECENT_REINFORCEMENT,
        self::DECAYED_HISTORY,
    ];

    private function __construct()
    {
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return self::ALL;
    }

    public static function is_valid(string $reason): bool
    {
        return in_array($reason, self::ALL, true);
    }
}
