<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseShadow;

/**
 * Closed 17-gate authorization vocabulary (M7.11).
 *
 * Exactly the M7.10 gate set, one-to-one, in fixed order.
 * Gates are evaluated by ShadowAuthorization; each resolves
 * explicitly to PASS or FAIL with no nullable ambiguity, and
 * any single FAIL denies restrictive hypothetical authority
 * (effective action stays MONITOR). No hidden authority gate
 * may be added: authorization is exactly these seventeen.
 */
final class ShadowGate
{
    public const GLOBAL_ENABLED          = 'global_enabled';
    public const EMERGENCY_DISABLE_CLEAR = 'emergency_disable_clear';
    public const ACTOR_KNOWN             = 'actor_known';
    public const STATE_COMPLETE          = 'state_complete';
    public const STATE_NON_DEGRADED      = 'state_non_degraded';
    public const MODEL_VERSIONS          = 'model_versions';
    public const POLICY_VERSION          = 'policy_version';
    public const EVIDENCE_FAMILIES       = 'evidence_families';
    public const CANDIDATE_CONDITION     = 'candidate_condition';
    public const NAT_SAFETY              = 'nat_safety';
    public const ROUTE_ELIGIBLE          = 'route_eligible';
    public const NOT_PRIVILEGED          = 'not_privileged';
    public const NOT_PROTECTED_AUTOMATION = 'not_protected_automation';
    public const NO_FAILURE              = 'no_failure';
    public const DURATION_WITHIN_CAP     = 'duration_within_cap';
    public const CIRCUIT_HEALTHY         = 'circuit_healthy';
    public const SPECIFIC_AUTHORITY      = 'specific_authority';

    /**
     * @var array<int,string> Fixed evaluation order.
     */
    private const ALL = [
        self::GLOBAL_ENABLED,
        self::EMERGENCY_DISABLE_CLEAR,
        self::ACTOR_KNOWN,
        self::STATE_COMPLETE,
        self::STATE_NON_DEGRADED,
        self::MODEL_VERSIONS,
        self::POLICY_VERSION,
        self::EVIDENCE_FAMILIES,
        self::CANDIDATE_CONDITION,
        self::NAT_SAFETY,
        self::ROUTE_ELIGIBLE,
        self::NOT_PRIVILEGED,
        self::NOT_PROTECTED_AUTOMATION,
        self::NO_FAILURE,
        self::DURATION_WITHIN_CAP,
        self::CIRCUIT_HEALTHY,
        self::SPECIFIC_AUTHORITY,
    ];

    /**
     * Maximum failed-gate codes carried by any result: all
     * seventeen gates are representable, nothing more.
     */
    public const MAX_FAILED_GATES = 17;

    private function __construct()
    {
    }

    /**
     * @return array<int,string> Fixed evaluation order.
     */
    public static function all(): array
    {
        return self::ALL;
    }

    public static function count(): int
    {
        return count(self::ALL);
    }

    public static function is_valid(string $value): bool
    {
        return in_array($value, self::ALL, true);
    }
}
