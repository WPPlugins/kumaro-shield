<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Declared inspection-representation vocabulary (M6.2, M6.1 §15).
 *
 * A future rule must name which view it evaluates; the engine
 * supplies exactly that view. M6.2 only fixes the vocabulary so
 * evidence codes stay comparable later.
 */
final class RequestRepresentation
{
    public const RAW                  = 'raw';
    public const NORMALIZED           = 'normalized';
    public const NORMALIZED_SECOND_PASS = 'normalized_second_pass';

    /**
     * @var array<int,string>
     */
    private const ALL = [
        self::RAW,
        self::NORMALIZED,
        self::NORMALIZED_SECOND_PASS,
    ];

    private function __construct()
    {
    }

    public static function is_valid(string $value): bool
    {
        return in_array($value, self::ALL, true);
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return self::ALL;
    }
}
