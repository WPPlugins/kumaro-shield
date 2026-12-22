<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Sole superglobal/stream boundary for request capture (M6.2, §51; M6.5 surface port).
 *
 * This is the only class in the Firewall namespace permitted to
 * read $_SERVER, $_GET, $_POST, $_COOKIE, $_FILES, or the raw
 * request body stream — enforced structurally. It snapshots them
 * into plain arrays once (no references retained) and hands the
 * snapshot to RequestContextFactory with caller-supplied
 * identity, WordPress context, clock, and identifier.
 * snapshot_env() still never carries query values: query
 * structure comes from the raw query string, and query values
 * never enter context state. Raw values reach ephemeral rule
 * inspection only through snapshot_surface_inputs(), which the
 * monitor runtime passes to the surface provider for exactly
 * one bounded evaluation.
 *
 * Nothing here hooks WordPress, blocks, persists, or emits
 * events. The body stream is read once through the injected
 * reader; surface intake reuses the buffered bytes and never
 * opens a second read.
 */final class SuperglobalRequestAdapter
{
    /**
     * @var BodyReader
     */
    private $body_reader;

    public function __construct(?BodyReader $body_reader = null)
    {
        $this->body_reader = $body_reader !== null
            ? $body_reader
            : new PhpInputBodyReader(FirewallBounds::MAX_BODY_BYTES_INSPECTED);
    }

    /**
     * Snapshot live PHP input state into factory-ready $env.
     *
     * Identity, WordPress context, clock, and identifier are
     * caller-supplied: this adapter resolves nothing and trusts
     * nothing beyond copying bounded snapshots.
     *
     * @param mixed $remote_identity M3.3-resolved client identity.
     * @param mixed $wordpress WordpressContext or null for anonymous.
     * @param mixed $request_id RequestId|string|null.
     * @param mixed $timestamp int|null.
     * @param mixed $budget InspectionBudget|null.
     * @return array<string,mixed>
     */
    public function snapshot_env($remote_identity = null, $wordpress = null, $request_id = null, $timestamp = null, $budget = null): array
    {
        // Superglobals are arrays by engine guarantee in a WordPress
        // runtime; the factory re-validates every shape it receives,
        // so a hostile overwrite degrades to empty input, not a fatal.
        $server  = $_SERVER;
        $post    = $_POST; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- FP: passive WAF sensor snapshot of raw attack traffic, where nonces are inapplicable; nothing here hooks, blocks, persists, or emits.
        $cookies = $_COOKIE;
        $files   = $_FILES; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- FP: passive WAF sensor snapshot of raw attack traffic, where nonces are inapplicable; nothing here hooks, blocks, persists, or emits.

        $body = $this->body_reader->read();

        return [
            'server'          => $this->bound_server($server),
            'post'            => $post,
            'cookies'         => $cookies,
            'files'           => $files,
            'body'            => $body,
            'body_truncated'  => $this->body_reader->truncated(),
            'remote_identity' => $remote_identity,
            'wordpress'       => $wordpress,
            'request_id'      => $request_id,
            'timestamp'       => $timestamp,
            'budget'          => $budget,
        ];
    }

    /**
     * Build a context directly from live state (convenience over
     * snapshot_env() + RequestContextFactory::from_env()).
     *
     * @param mixed $remote_identity
     * @param mixed $wordpress
     * @param mixed $request_id
     * @param mixed $timestamp
     * @param mixed $budget
     */
    public function snapshot_context($remote_identity = null, $wordpress = null, $request_id = null, $timestamp = null, $budget = null): RequestContext
    {
        return RequestContextFactory::from_env(
            $this->snapshot_env($remote_identity, $wordpress, $request_id, $timestamp, $budget)
        );
    }

    /**
     * Snapshot ephemeral surface inputs for one bounded evaluation
     * (M6.5 monitor port).
     *
     * Reads live query values here so no other runtime class ever
     * touches request globals; POST, headers, and the raw JSON
     * candidate are derived from the given $env snapshot (which
     * already holds the single body read) instead of re-reading
     * globals or reopening the input stream.
     *
     * @param array<string,mixed> $env Output of snapshot_env().
     * @return array<string,mixed> Surface arrays (get/post/headers/json_raw).
     */
    public function snapshot_surface_inputs(array $env): array
    {
        // Superglobals are arrays by engine guarantee (see
        // snapshot_env()); the surface provider re-validates
        // every shape, so a hostile overwrite degrades to an
        // incomplete surface, never a fatal.
        $get = $_GET; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- FP: monitor-surface query intake for exactly one bounded evaluation; read-only and re-validated by the surface provider, nonces inapplicable.

        $post = isset($env['post']) && is_array($env['post']) ? $env['post'] : $_POST; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- FP: WAF surface intake preferring the validated $env snapshot with a raw-snapshot fallback for monitor-only evaluation; nonces inapplicable to sensor intake.

        $server = isset($env['server']) && is_array($env['server']) ? $env['server'] : [];

        $body = isset($env['body']) && is_string($env['body']) ? $env['body'] : '';

        return [
            'get'      => $get,
            'post'     => $post,
            'headers'  => $this->surface_headers($server),
            'json_raw' => $body,
        ];
    }

    /**
     * Map the bounded server snapshot to header name/value pairs
     * for surface intake. Credential-carrying names are dropped
     * here (the provider allowlists again); values pass through
     * untouched for provider-side bounding.
     *
     * @param array<mixed,mixed> $server
     * @return array<string,mixed>
     */
    private function surface_headers(array $server): array
    {
        $headers = [];

        foreach ($server as $key => $value) {
            if (!is_string($key) || strpos($key, 'HTTP_') !== 0) {
                continue;
            }

            $name = strtolower(str_replace('_', '-', substr($key, 5)));

            if ($name === '' || $name === 'host' || $name === 'cookie' || $name === 'cookie2') {
                continue;
            }

            if ($name === 'authorization'
                || $name === 'proxy-authenticate'
                || $name === 'proxy-authorization'
                || $name === 'set-cookie'
                || $name === 'set-cookie2') {
                continue;
            }

            $headers[$name] = $value;
        }

        if (isset($server['CONTENT_TYPE'])) {
            $headers['content-type'] = $server['CONTENT_TYPE'];
        }

        if (isset($server['CONTENT_LENGTH'])) {
            $headers['content-length'] = $server['CONTENT_LENGTH'];
        }

        return $headers;
    }

    /**
     * Copy only server keys the factory reads, dropping anything
     * novel a hostile SAPI might inject. Values pass through
     * untouched here; validation happens in the value objects.
     *
     * @param array<mixed,mixed> $server
     * @return array<string,mixed>
     */
    private function bound_server(array $server): array
    {
        $kept = [];

        foreach ($server as $key => $value) {
            if (!is_string($key)) {
                continue;
            }

            if (strpos($key, 'HTTP_') === 0
                || $key === 'REQUEST_METHOD'
                || $key === 'REQUEST_URI'
                || $key === 'QUERY_STRING'
                || $key === 'HTTPS'
                || $key === 'SERVER_PORT'
                || $key === 'SERVER_ADDR'
                || $key === 'SCRIPT_NAME'
                || $key === 'CONTENT_TYPE'
                || $key === 'CONTENT_LENGTH'
                || $key === 'BLOG_ID') {
                $kept[$key] = $value;
            }
        }

        return $kept;
    }
}
