<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Typed route classification vocabulary (M6.2).
 *
 * Closed string set so policy and rules switch deterministically.
 * Classification itself lives in RouteClassifier; this class owns
 * the vocabulary, validation, and the WEBHOOK-gating rule (webhook
 * status is never inferred from URL substrings — it requires
 * explicit trusted route metadata supplied at enrichment time).
 */
final class RouteClass
{
    public const FRONTEND = 'frontend';
    public const WP_ADMIN = 'wp_admin';
    public const REST     = 'rest';
    public const AJAX     = 'ajax';
    public const CRON     = 'cron';
    public const LOOPBACK = 'loopback';
    public const WEBHOOK  = 'webhook';
    public const XMLRPC   = 'xmlrpc';
    public const LOGIN    = 'login';
    public const OTHER    = 'other';

    /**
     * @var array<int,string>
     */
    private const ALL = [
        self::FRONTEND,
        self::WP_ADMIN,
        self::REST,
        self::AJAX,
        self::CRON,
        self::LOOPBACK,
        self::WEBHOOK,
        self::XMLRPC,
        self::LOGIN,
        self::OTHER,
    ];

    private function __construct()
    {
    }

    public static function is_valid(string $value): bool
    {
        return in_array($value, self::ALL, true);
    }

    /**
     * Coerce an untrusted candidate to the closed set; anything
     * outside becomes OTHER rather than failing.
     *
     * @param mixed $candidate
     */
    public static function coerce($candidate): string
    {
        if (is_string($candidate) && self::is_valid($candidate)) {
            return $candidate;
        }

        return self::OTHER;
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return self::ALL;
    }
}
