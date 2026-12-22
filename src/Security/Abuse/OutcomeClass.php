<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Closed structural outcome vocabulary (M7.5).
 *
 * HTTP results normalized to eight outcome classes. The
 * future runtime supplies statuses; assessment consumes only
 * these classes — never status strings, never bodies, never
 * reason phrases. Missing resources are one class among
 * equals here: MISSING_RESOURCE != PROBING is enforced by
 * the assessor (which demands corroborating dimensions),
 * never by wishful reading of this list.
 */
final class OutcomeClass
{
    public const SUCCESS        = 'success';
    public const REDIRECT       = 'redirect';
    public const MISSING        = 'missing_resource';
    public const AUTH_REQUIRED  = 'auth_required';
    public const ACCESS_DENIED  = 'access_denied';
    public const CLIENT_ERROR   = 'client_error';
    public const SERVER_ERROR   = 'server_error';
    public const UNKNOWN        = 'unknown';

    /**
     * @var array<int,string>
     */
    private const ALL = [
        self::SUCCESS,
        self::REDIRECT,
        self::MISSING,
        self::AUTH_REQUIRED,
        self::ACCESS_DENIED,
        self::CLIENT_ERROR,
        self::SERVER_ERROR,
        self::UNKNOWN,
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

    public static function is_valid(string $outcome): bool
    {
        return in_array($outcome, self::ALL, true);
    }

    /**
     * Normalize an HTTP status to its outcome class. Only the
     * numeric code is read; bodies are never consulted and 404
     * maps to MISSING (a fact) rather than to any conclusion.
     *
     * @param mixed $status Untrusted status candidate.
     */
    public static function from_status($status): string
    {
        if (!is_int($status) || $status < 100 || $status > 599) {
            return self::UNKNOWN;
        }

        if ($status === 404 || $status === 410) {
            return self::MISSING;
        }

        if ($status === 401) {
            return self::AUTH_REQUIRED;
        }

        if ($status === 403) {
            return self::ACCESS_DENIED;
        }

        if ($status >= 200 && $status <= 299) {
            return self::SUCCESS;
        }

        if ($status >= 300 && $status <= 399) {
            return self::REDIRECT;
        }

        if ($status >= 400 && $status <= 499) {
            return self::CLIENT_ERROR;
        }

        return self::SERVER_ERROR;
    }
}
