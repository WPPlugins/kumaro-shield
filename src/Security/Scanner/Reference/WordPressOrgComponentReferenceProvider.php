<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Reference;

use Kumaro\Shield\Security\Scanner\Component\ComponentIdentity;
use Kumaro\Shield\Security\Scanner\Integrity\IntegrityException;
use Kumaro\Shield\Security\Scanner\Run\Clock;

/**
 * Official WordPress.org component reference provider (M5.5).
 *
 * Serves regular plugins from the documented plugin-checksum
 * endpoint (WP-CLI WpOrgApi source, OBSERVED live):
 * `https://downloads.wordpress.org/plugin-checksums/{slug}/{version}.json`
 * with dual md5+sha256 digests and echo-bound slug+version.
 *
 * Everything else answers UNSUPPORTED without touching the
 * network: themes and child themes have no official checksum
 * endpoint (OBSERVED 404; upstream request open since 2020), and
 * mu-plugins and drop-ins have no package identity to address.
 * Uncertain identities likewise fire no request — an uncertain
 * slug is a local identity problem, and sending it to the network
 * would leak local directory guesses while proving nothing.
 *
 * Session discipline mirrors M5.4: per-instance in-memory memo
 * for AVAILABLE and definitive UNSUPPORTED answers (transient
 * UNAVAILABLE and INVALID stay retry-friendly), a bounded number
 * of remote lookups per session (sites with hundreds of
 * components must not fire hundreds of requests in one batch —
 * over-budget components defer as UNAVAILABLE, never as
 * changed), and persistent cache DEFERRED (no TTL, no autoload
 * option, no cross-request poisoning surface).
 */
final class WordPressOrgComponentReferenceProvider implements ComponentReferenceProvider
{
    public const ENDPOINT = 'https://downloads.wordpress.org/plugin-checksums/';

    public const DEFAULT_TIMEOUT_SECONDS = 15;

    /**
     * Remote lookups per provider session: one lookup verifies one
     * component release, so even a large multisite plugin farm
     * stays bounded inside a scan batch. Deferred components keep
     * UNAVAILABLE (retryable), never a changed verdict.
     */
    public const DEFAULT_MAX_REQUESTS_PER_SESSION = 50;

    /**
     * @var HttpClient
     */
    private $http;

    /**
     * @var Clock
     */
    private $clock;

    /**
     * @var int
     */
    private $timeout_seconds;

    /**
     * @var int
     */
    private $max_requests;

    /**
     * @var array<string,ComponentReferenceResult>
     */
    private $memo = [];

    /**
     * @var int Remote attempts this session (memo hits cost nothing).
     */
    private $requests_made = 0;

    /**
     * @throws IntegrityException On out-of-bounds configuration.
     */
    public function __construct(
        HttpClient $http,
        Clock $clock,
        int $timeout_seconds = self::DEFAULT_TIMEOUT_SECONDS,
        int $max_requests = self::DEFAULT_MAX_REQUESTS_PER_SESSION
    ) {
        if ($timeout_seconds < 1 || $timeout_seconds > 120) {
            throw new IntegrityException('Component reference timeout out of bounds.');
        }

        if ($max_requests < 1 || $max_requests > 1000) {
            throw new IntegrityException('Component reference request budget out of bounds.');
        }

        $this->http            = $http;
        $this->clock           = $clock;
        $this->timeout_seconds = $timeout_seconds;
        $this->max_requests    = $max_requests;
    }

    public function fetch(ComponentIdentity $identity): ComponentReferenceResult
    {
        if (!$identity->can_bind_reference()) {
            return ComponentReferenceResult::identity_uncertain($identity);
        }

        if (!\Kumaro\Shield\Security\Scanner\Component\ComponentType::has_wordpress_org_endpoint($identity->type())) {
            // No official endpoint for this kind: definitive, no
            // request, memoized below like any UNSUPPORTED answer.
            return $this->remember(
                $identity,
                ComponentReferenceResult::unsupported($identity, ComponentReferenceResult::REASON_TYPE_UNSUPPORTED)
            );
        }

        $key = $identity->cache_key();

        if (array_key_exists($key, $this->memo)) {
            return $this->memo[$key];
        }

        if ($this->requests_made >= $this->max_requests) {
            return ComponentReferenceResult::unavailable($identity, ComponentReferenceResult::REASON_BUDGET_DEFERRED);
        }

        $this->requests_made++;

        $response = $this->http->get(self::build_request_url($identity), $this->timeout_seconds);

        if ($response->is_transport_error()) {
            return ComponentReferenceResult::unavailable($identity, ComponentReferenceResult::REASON_TRANSPORT);
        }

        if ($response->status_code() === 404) {
            // OBSERVED authoritative "no data for this identity"
            // (unknown slug or unknown version — the service does
            // not distinguish, so neither do we): definitive.
            return $this->remember(
                $identity,
                ComponentReferenceResult::unsupported($identity, ComponentReferenceResult::REASON_NOT_FOUND)
            );
        }

        if ($response->status_code() !== 200) {
            return ComponentReferenceResult::unavailable($identity, ComponentReferenceResult::REASON_HTTP_ERROR);
        }

        $body = $response->body();

        if (!is_string($body) || strlen($body) > ComponentReferenceManifest::MAX_RESPONSE_BYTES) {
            return ComponentReferenceResult::invalid($identity);
        }

        $decoded = json_decode($body, true);

        if (!is_array($decoded)) {
            return ComponentReferenceResult::invalid($identity);
        }

        try {
            $manifest = ComponentReferenceManifest::from_response($decoded, $identity, $this->clock->now());
        } catch (IntegrityException $exception) {
            return ComponentReferenceResult::invalid($identity);
        }

        return $this->remember($identity, ComponentReferenceResult::available($identity, $manifest));
    }

    /**
     * Fixed authority plus encoded identity — the URL authority can
     * never be influenced by identity values (pure: unit-tested).
     * Only the lookup identity travels (slug+version in the path);
     * no site URL, no server paths, no hashes, no credentials.
     */
    public static function build_request_url(ComponentIdentity $identity): string
    {
        return self::ENDPOINT
            . rawurlencode($identity->slug())
            . '/'
            . rawurlencode($identity->version())
            . '.json';
    }

    public function requests_made(): int
    {
        return $this->requests_made;
    }

    private function remember(ComponentIdentity $identity, ComponentReferenceResult $result): ComponentReferenceResult
    {
        $this->memo[$identity->cache_key()] = $result;

        return $result;
    }
}
