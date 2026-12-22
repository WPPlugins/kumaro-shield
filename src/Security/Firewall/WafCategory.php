<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * WAF rule category vocabulary (M6.3 foundation).
 *
 * Exactly the approved initial set: categories describe the
 * suspicious BEHAVIOR a rule family represents — never a
 * compromise claim. When in doubt the weaker category wins.
 * Expansion requires architecture review, not convenience.
 */
final class WafCategory
{
    public const SQL_INJECTION     = 'sql_injection';
    public const XSS               = 'xss';
    public const PATH_TRAVERSAL    = 'path_traversal';
    public const FILE_INCLUSION    = 'file_inclusion';
    public const COMMAND_INJECTION = 'command_injection';
    public const PHP_INJECTION     = 'php_injection';
    public const REQUEST_ANOMALY   = 'request_anomaly';
    public const PROTOCOL_ANOMALY  = 'protocol_anomaly';
    public const UPLOAD_ANOMALY    = 'upload_anomaly';

    /**
     * @throws \InvalidArgumentException On unknown categories.
     */
    public static function assert_valid(string $category): void
    {
        if ($category !== self::SQL_INJECTION
            && $category !== self::XSS
            && $category !== self::PATH_TRAVERSAL
            && $category !== self::FILE_INCLUSION
            && $category !== self::COMMAND_INJECTION
            && $category !== self::PHP_INJECTION
            && $category !== self::REQUEST_ANOMALY
            && $category !== self::PROTOCOL_ANOMALY
            && $category !== self::UPLOAD_ANOMALY) {
            throw new \InvalidArgumentException('Invalid WAF rule category.');
        }
    }
}
