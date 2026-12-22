<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Closed M7.1 signal vocabulary as a PHP 7.4-compatible
 * contract (M7.2). No native enums: class constants plus
 * validation, following the M6 RouteClass convention.
 *
 * These names double as the closed counter vocabulary for
 * behavioral state: counters may only be keyed by these
 * codes, so arbitrary attacker-derived counter names can
 * never exist.
 */
final class AbuseSignalCode
{
    public const REQUEST_FREQUENCY        = 'request_frequency';
    public const BURST_ACTIVITY           = 'burst_activity';
    public const ROUTE_DIVERSITY          = 'route_diversity';
    public const ERROR_FREQUENCY          = 'error_frequency';
    public const AUTH_FAILURE_ACTIVITY    = 'auth_failure_activity';
    public const WAF_SIGNAL_ACTIVITY      = 'waf_signal_activity';
    public const RESOURCE_ENUMERATION     = 'resource_enumeration';
    public const MISSING_RESOURCE_PROBING = 'missing_resource_probing';
    public const AUTOMATION_PATTERN       = 'automation_pattern';
    public const REPETITIVE_REQUEST       = 'repetitive_request_pattern';
    public const METHOD_ANOMALY           = 'method_anomaly';

    /**
     * @var array<int,string>
     */
    private const ALL = [
        self::REQUEST_FREQUENCY,
        self::BURST_ACTIVITY,
        self::ROUTE_DIVERSITY,
        self::ERROR_FREQUENCY,
        self::AUTH_FAILURE_ACTIVITY,
        self::WAF_SIGNAL_ACTIVITY,
        self::RESOURCE_ENUMERATION,
        self::MISSING_RESOURCE_PROBING,
        self::AUTOMATION_PATTERN,
        self::REPETITIVE_REQUEST,
        self::METHOD_ANOMALY,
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

    public static function is_valid(string $code): bool
    {
        return in_array($code, self::ALL, true);
    }
}
