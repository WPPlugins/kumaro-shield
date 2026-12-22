<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Reference;

/**
 * Transient-cached HTTP decorator for checksum references (WP3
 * shared-hosting viability).
 *
 * Checksum URLs are version-pinned and therefore immutable: the
 * core checksum set for 7.1.5/en_US never changes, so
 * re-fetching it on every scan batch (fresh cron processes
 * share no memo) wastes seconds per batch on slow hosting.
 * This decorator caches successful (HTTP 200) response bodies
 * in transients keyed by URL hash. Transport failures and
 * non-200 responses are never cached and retry next batch.
 *
 * Safety: cached bodies re-enter the providers' schema
 * validation (from_response), so a corrupt or poisoned cache
 * entry fails closed to unavailable/unsupported — never to a
 * forged manifest. Transients never autoload and self-expire.
 * Storage is injected (never called directly) so the Scanner
 * domain stays framework-free; the bootstrap supplies the
 * WordPress transient closures.
 */
final class CachingHttpClient implements HttpClient
{
    public const TRANSIENT_PREFIX = 'kss_chk_';

    public const TTL_SECONDS = 21600;

    public const MAX_CACHED_BYTES = 1048576;

    /**
     * @var HttpClient
     */
    private $inner;

    /**
     * @var callable
     */
    private $transient_reader;

    /**
     * @var callable
     */
    private $transient_writer;

    /**
     * @param callable $transient_reader Receives the transient name; returns mixed.
     * @param callable $transient_writer Receives (name, value, ttl); returns bool.
     */
    public function __construct(
        HttpClient $inner,
        callable $transient_reader,
        callable $transient_writer
    ) {
        $this->inner            = $inner;
        $this->transient_reader = $transient_reader;
        $this->transient_writer = $transient_writer;
    }

    public function get(string $url, int $timeout_seconds): HttpResponse
    {
        $cached = $this->read_cached($url);

        if ($cached !== null) {
            return $cached;
        }

        $response = $this->inner->get($url, $timeout_seconds);

        $this->maybe_cache($url, $response);

        return $response;
    }

    private function cache_key(string $url): string
    {
        return self::TRANSIENT_PREFIX . hash('sha256', $url);
    }

    private function read_cached(string $url): ?HttpResponse
    {
        try {
            $stored = call_user_func($this->transient_reader, $this->cache_key($url));
        } catch (\Throwable $exception) {
            return null;
        }

        if (!is_array($stored)
            || !isset($stored['code'], $stored['body'])
            || !is_int($stored['code'])
            || !is_string($stored['body'])
            || $stored['code'] !== 200
        ) {
            return null;
        }

        return HttpResponse::create($stored['code'], $stored['body'], null);
    }

    private function maybe_cache(string $url, HttpResponse $response): void
    {
        if ($response->is_transport_error() || $response->status_code() !== 200) {
            return;
        }

        $body = $response->body();

        if (!is_string($body) || $body === '' || strlen($body) > self::MAX_CACHED_BYTES) {
            return;
        }

        try {
            call_user_func(
                $this->transient_writer,
                $this->cache_key($url),
                ['code' => 200, 'body' => $body],
                self::TTL_SECONDS
            );
        } catch (\Throwable $exception) {
            // A failed cache write only costs a future refetch.
        }
    }
}
