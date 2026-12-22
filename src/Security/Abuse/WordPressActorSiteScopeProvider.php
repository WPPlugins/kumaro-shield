<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Production site-scope adapter (M7.2).
 *
 * Scope format: "site:{blog_id}:{root8}", where blog_id comes
 * from get_current_blog_id() when available (0 otherwise, so
 * single-site installs are deterministic) and root8 is 8 hex
 * characters of SHA-256 over ABSPATH ('unknown-root' when the
 * constant is unavailable, e.g. early bootstrap or tests).
 *
 * No database reads: scope must be derivable on every request
 * without I/O. Multisite separation comes from the blog id;
 * same-blog separation across cloned installs comes from the
 * installation path hash layered over unique-per-install
 * WordPress secret keys. Multisite behavior is architected
 * here, not validated live (MULTISITE_VALIDATION remains
 * NOT_AVAILABLE per the M7.1 limitations).
 */
final class WordPressActorSiteScopeProvider implements ActorSiteScopeProvider
{
    public const MAX_SCOPE_LENGTH = 64;

    public function site_scope(): string
    {
        $blog_id = 0;

        if (function_exists('get_current_blog_id')) {
            $candidate = get_current_blog_id();

            $blog_id = $candidate > 0 ? (int) $candidate : 0;
        }

        $root = defined('ABSPATH') && is_string(ABSPATH) ? ABSPATH : 'unknown-root';
        $root_hash = substr(hash('sha256', $root), 0, 8);

        $scope = 'site:' . $blog_id . ':' . $root_hash;

        if (strlen($scope) > self::MAX_SCOPE_LENGTH) {
            $scope = substr($scope, 0, self::MAX_SCOPE_LENGTH);
        }

        return $scope;
    }

    /**
     * Validate an untrusted scope candidate (storage hydration,
     * configuration input): bounded length, strict charset.
     */
    public static function is_valid_scope(string $candidate): bool
    {
        if ($candidate === '' || strlen($candidate) > self::MAX_SCOPE_LENGTH) {
            return false;
        }

        return preg_match('/^[A-Za-z0-9:._-]+$/', $candidate) === 1;
    }
}
