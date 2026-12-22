<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Typed parameter-source identity (M6.2, M6.1 §16).
 *
 * Sources are never flattened into one map: the same payload in
 * PATH versus JSON versus COOKIE has different meaning, parsers,
 * and false-positive profiles. Rules declare sources; evidence
 * records them.
 */
final class RequestSource
{
    public const GET            = 'get';
    public const POST_FORM      = 'post_form';
    public const JSON           = 'json';
    public const COOKIE         = 'cookie';
    public const HEADER         = 'header';
    public const PATH           = 'path';
    public const FILES_METADATA = 'files_metadata';

    /**
     * @var array<int,string>
     */
    private const ALL = [
        self::GET,
        self::POST_FORM,
        self::JSON,
        self::COOKIE,
        self::HEADER,
        self::PATH,
        self::FILES_METADATA,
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
