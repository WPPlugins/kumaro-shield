<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Integrity;

/**
 * Component file hashing port (M5.5 foundation).
 *
 * Streaming only, algorithm-explicit: callers name md5 or sha256
 * per manifest entry (sha256 first whenever the authority
 * publishes it), and the result tags which algorithm ran so
 * observations compare against the matching accepted list.
 */
interface ComponentFileHasher
{
    public function hash_file(string $absolute_path, int $max_bytes, string $algorithm): ComponentHashResult;
}
