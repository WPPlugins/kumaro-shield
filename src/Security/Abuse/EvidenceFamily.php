<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Closed evidence-family vocabulary (M7.6).
 *
 * Families name independent evidence dimensions so the
 * decision table can require corroboration ACROSS them
 * instead of stacking readings of the same fact. An
 * assessment and the signal derived from it are one family,
 * never two: FREQUENCY means the M7.4 assessment, PROBING
 * the M7.5 assessment, regardless of how many signals each
 * produced. Double-counting the same underlying fact as two
 * families is a structural error the classifier refuses by
 * construction (families are a set, and each maps to exactly
 * one input).
 */
final class EvidenceFamily
{
    public const FREQUENCY          = 'frequency';
    public const PROBING            = 'probing';
    public const AUTHENTICATION     = 'authentication';
    public const WAF                = 'waf';
    public const EXPECTED_AUTOMATION = 'expected_automation';
    public const CONTEXT            = 'context';

    /**
     * @var array<int,string>
     */
    private const ALL = [
        self::FREQUENCY,
        self::PROBING,
        self::AUTHENTICATION,
        self::WAF,
        self::EXPECTED_AUTOMATION,
        self::CONTEXT,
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

    public static function is_valid(string $family): bool
    {
        return in_array($family, self::ALL, true);
    }
}
