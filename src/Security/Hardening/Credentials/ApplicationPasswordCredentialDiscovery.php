<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Credentials;

/**
 * Bounded Application Password credential discovery (M4.12
 * second automatic control).
 *
 * Determines whether existing Application Password credentials
 * are known to exist, returning only a bounded classification
 * plus two small integer counts. It never retrieves credential
 * secrets for display, never persists credential material
 * anywhere, and never lists usernames: per-user password rows
 * are counted and immediately discarded.
 *
 * Boundedness: at most MAX_USERS_SCANNED user records are ever
 * inspected per assessment. Zero is reported only when the
 * scan provably covered every user (no overflow); when more
 * users exist than the bound — or when any seam is unreadable
 * — the result is UNKNOWN, which callers must never treat as
 * zero. Finding even one credential is proof of presence, so
 * ONE_OR_MORE is returned regardless of truncation (with the
 * truncation flag set so partial counts are never displayed
 * as exact totals).
 *
 * Never runs on ordinary frontend requests: production wires
 * it only into the hardening administration assessment path
 * and the fresh submission eligibility check. Never throws:
 * every failure degrades to UNKNOWN.
 */
final class ApplicationPasswordCredentialDiscovery
{
    /**
     * Maximum user records inspected per assessment. Small
     * sites scan exhaustively; larger sites degrade to UNKNOWN
     * rather than assume an unproven zero.
     */
    public const MAX_USERS_SCANNED = 100;

    /**
     * @var callable Candidate user IDs: receives the fetch limit, returns the ID list.
     */
    private $user_ids_fn;

    /**
     * @var callable Per-user credential rows: receives a user ID, returns rows for counting only.
     */
    private $passwords_for_user_fn;

    /**
     * @var int
     */
    private $max_users;

    /**
     * @param callable|null $user_ids_fn           (int $limit): mixed candidate user IDs, oldest first.
     * @param callable|null $passwords_for_user_fn (int $user_id): mixed credential rows for counting only.
     * @param int $max_users Scan bound; must stay positive and bounded.
     *
     * @throws \InvalidArgumentException When the bound is not a positive bounded integer.
     */
    public function __construct(
        ?callable $user_ids_fn = null,
        ?callable $passwords_for_user_fn = null,
        int $max_users = self::MAX_USERS_SCANNED
    ) {
        if ($max_users < 1 || $max_users > 10000) {
            throw new \InvalidArgumentException(
                'Credential discovery requires a positive bounded user scan limit.'
            );
        }

        $this->user_ids_fn           = $user_ids_fn !== null ? $user_ids_fn : [self::class, 'default_user_ids'];
        $this->passwords_for_user_fn = $passwords_for_user_fn !== null ? $passwords_for_user_fn : [self::class, 'default_passwords_for_user'];
        $this->max_users             = $max_users;
    }

    /**
     * Production default wired to supported WordPress APIs.
     */
    public static function default(): self
    {
        return new self(null, null, self::MAX_USERS_SCANNED);
    }

    public function max_users(): int
    {
        return $this->max_users;
    }

    /**
     * Classify credential existence. Never throws: any failure
     * — missing WordPress APIs, unreadable state, malformed
     * rows — degrades to UNKNOWN.
     */
    public function assess(): ApplicationPasswordCredentialState
    {
        try {
            $candidate_ids = call_user_func($this->user_ids_fn, $this->max_users + 1);
        } catch (\Throwable $e) {
            return ApplicationPasswordCredentialState::unknown();
        }

        if (!is_array($candidate_ids)) {
            return ApplicationPasswordCredentialState::unknown();
        }

        $candidate_ids = array_values($candidate_ids);
        $truncated     = count($candidate_ids) > $this->max_users;
        $scan_ids      = array_slice($candidate_ids, 0, $this->max_users);

        $credential_total = 0;
        $users_with       = 0;

        foreach ($scan_ids as $user_id) {
            if (!is_int($user_id) && !(is_string($user_id) && ctype_digit($user_id))) {
                return ApplicationPasswordCredentialState::unknown();
            }

            try {
                $rows = call_user_func($this->passwords_for_user_fn, (int) $user_id);
            } catch (\Throwable $e) {
                return ApplicationPasswordCredentialState::unknown();
            }

            if (!is_array($rows)) {
                return ApplicationPasswordCredentialState::unknown();
            }

            $count = count($rows);

            if ($count > 0) {
                $credential_total += $count;
                $users_with++;
            }
        }

        if ($credential_total > 0) {
            try {
                return ApplicationPasswordCredentialState::one_or_more($credential_total, $users_with, $truncated);
            } catch (\Throwable $e) {
                return ApplicationPasswordCredentialState::unknown();
            }
        }

        if ($truncated) {
            // The bound stopped the scan before every user was
            // covered: absence here proves nothing.
            return ApplicationPasswordCredentialState::unknown();
        }

        return ApplicationPasswordCredentialState::zero();
    }

    /**
     * Default candidate user IDs: up to the requested limit,
     * oldest first for deterministic scans. The user query
     * contract guarantees a list; an empty list on a live
     * site proves nothing (the viewing administrator exists),
     * so it reads as unreadable, never as zero.
     *
     * @return array<int>
     *
     * @throws \RuntimeException When user enumeration is unavailable.
     */
    private static function default_user_ids(int $limit): array
    {
        if (!function_exists('get_users')) {
            throw new \RuntimeException('Credential discovery: user enumeration is unavailable.');
        }

        $users = get_users(['fields' => 'ID', 'number' => $limit, 'offset' => 0]);

        if ($users === []) {
            throw new \RuntimeException('Credential discovery: user enumeration returned no users.');
        }

        $ids = [];

        foreach ($users as $user) {
            if (is_int($user)) {
                $ids[] = $user;

                continue;
            }

            if (is_string($user) && ctype_digit($user)) {
                $ids[] = (int) $user;

                continue;
            }

            throw new \RuntimeException('Credential discovery: user enumeration returned an unusable identifier.');
        }

        return $ids;
    }

    /**
     * Default per-user credential rows for counting only. Rows
     * are returned to the caller for an immediate count and
     * then discarded; no row content is ever persisted. The
     * API contract guarantees a list, normalized here to a
     * dense list for counting.
     *
     * @return array<int,mixed>
     *
     * @throws \RuntimeException When the Application Password API is unavailable.
     */
    private static function default_passwords_for_user(int $user_id): array
    {
        if (!class_exists('WP_Application_Passwords')) {
            throw new \RuntimeException('Credential discovery: the Application Password API is unavailable.');
        }

        return array_values(\WP_Application_Passwords::get_user_application_passwords($user_id));
    }
}
