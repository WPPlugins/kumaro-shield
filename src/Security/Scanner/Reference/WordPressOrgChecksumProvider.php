<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Reference;

use Kumaro\Shield\Security\Scanner\Integrity\IntegrityException;
use Kumaro\Shield\Security\Scanner\Run\Clock;

/**
 * Official WordPress.org checksum provider (M5.4 foundation).
 *
 * Fixed endpoint, version+locale-bound identity, TLS-only transport,
 * strict response validation, and per-instance in-memory memoization
 * (AVAILABLE and definitive UNSUPPORTED answers; transient
 * UNAVAILABLE/INVALID are never memoized, staying retry-friendly).
 * Persistent cache is DEFERRED by architecture decision: the memo
 * lives exactly as long as the explicit scan session holding this
 * instance, so there is no TTL, no autoload option, and no
 * cross-request poisoning surface in M5.4.
 */
final class WordPressOrgChecksumProvider implements CoreChecksumProvider
{
    public const ENDPOINT = 'https://api.wordpress.org/core/checksums/1.0/';

    public const DEFAULT_TIMEOUT_SECONDS = 15;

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
     * @var array<string,CoreChecksumResult>
     */
    private $memo = [];

    /**
     * @throws IntegrityException On out-of-bounds configuration.
     */
    public function __construct(HttpClient $http, Clock $clock, int $timeout_seconds = self::DEFAULT_TIMEOUT_SECONDS)
    {
        if ($timeout_seconds < 1 || $timeout_seconds > 120) {
            throw new IntegrityException('Checksum timeout out of bounds.');
        }

        $this->http            = $http;
        $this->clock           = $clock;
        $this->timeout_seconds = $timeout_seconds;
    }

    public function fetch(WordPressCoreIdentity $identity): CoreChecksumResult
    {
        $key = $identity->cache_key();

        if (array_key_exists($key, $this->memo)) {
            return $this->memo[$key];
        }

        $response = $this->http->get(self::build_request_url($identity), $this->timeout_seconds);

        if ($response->is_transport_error() || $response->status_code() !== 200) {
            // Transient or blocked: honestly unavailable, never a
            // verdict, never memoized.
            return CoreChecksumResult::unavailable($identity);
        }

        $body = $response->body();

        if (!is_string($body) || strlen($body) > CoreChecksumManifest::MAX_RESPONSE_BYTES) {
            return CoreChecksumResult::invalid($identity);
        }

        $decoded = json_decode($body, true);

        if (!is_array($decoded)) {
            return CoreChecksumResult::invalid($identity);
        }

        if (array_key_exists('checksums', $decoded) && $decoded['checksums'] === false) {
            // OBSERVED authoritative "no data for this identity"
            // (unknown version or locale): definitive, memoized.
            $unsupported = CoreChecksumResult::unsupported($identity);
            $this->memo[$key] = $unsupported;

            return $unsupported;
        }

        try {
            $manifest = CoreChecksumManifest::from_response($decoded, $identity, $this->clock->now());
        } catch (IntegrityException $exception) {
            return CoreChecksumResult::invalid($identity);
        }

        $available       = CoreChecksumResult::create(CoreChecksumResult::AVAILABLE, $identity, $manifest);
        $this->memo[$key] = $available;

        return $available;
    }

    /**
     * Fixed authority plus encoded identity — the URL authority can
     * never be influenced by identity values (pure: unit-tested).
     */
    public static function build_request_url(WordPressCoreIdentity $identity): string
    {
        return self::ENDPOINT
            . '?version=' . rawurlencode($identity->version())
            . '&locale=' . rawurlencode($identity->locale());
    }
}
