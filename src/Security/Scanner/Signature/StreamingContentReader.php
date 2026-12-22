<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Signature;

/**
 * Bounded streaming file reader (M5.7 production content path).
 *
 * The single authorized content reader for signature scanning
 * (structural pin, alongside the two streaming hashers): 64 KiB
 * `fread()` chunks — never whole-file slurps, never line-based
 * unbounded `fgets()` — with three fail-closed rules. A
 * stat-first refusal bounds hostile multi-gigabyte files to one
 * stat; mid-stream growth past the cap stops without further
 * reads; size/mtime drift between open and EOF latches UNSTABLE
 * so active-update bytes can never become evidence. NUL bytes,
 * binary payloads, and single enormous lines are ordinary chunk
 * contents: nothing here interprets, tokenizes, or executes.
 */
final class StreamingContentReader implements SignatureContentReader
{
    public const CHUNK_BYTES = 65536;

    public function open(string $absolute_path, int $max_bytes): ContentStream
    {
        if ($absolute_path === '' || strpos($absolute_path, "\0") !== false) {
            throw new \InvalidArgumentException('Content path must be non-empty and NUL-free.');
        }

        if ($max_bytes < 1) {
            throw new \InvalidArgumentException('Content byte budget must be positive.');
        }

        return new StreamingContentStream($absolute_path, $max_bytes);
    }
}
