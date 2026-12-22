<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Reference;

/**
 * Narrow HTTP client port (M5.4 foundation).
 *
 * One method, explicit timeout, bounded outcome. No Guzzle, no
 * library: the production adapter is WordPress HTTP, tests use a
 * fake. TLS policy, redirect policy and user-agent live in the
 * adapter, size/schema validation in the provider.
 */
interface HttpClient
{
    public function get(string $url, int $timeout_seconds): HttpResponse;
}
