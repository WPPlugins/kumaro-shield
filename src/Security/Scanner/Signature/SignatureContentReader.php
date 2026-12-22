<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Signature;

/**
 * Bounded content-reader port (M5.7 foundation).
 *
 * The ONLY seam through which signature scanning obtains file
 * bytes: evaluators open named streams, matchers consume them,
 * and nothing else in the signature layer touches the filesystem.
 * Fakes script chunks, mid-stream morphs, disappearances, and
 * instability deterministically, so every hostile timing gets a
 * unit test without touching a real disk.
 */
interface SignatureContentReader
{
    /**
     * Open a forward-only stream over an already-authorized
     * absolute path (fresh containment proven by the caller —
     * this port re-checks nothing and invents no paths).
     *
     * @throws \InvalidArgumentException On unusable arguments (caller bug).
     */
    public function open(string $absolute_path, int $max_bytes): ContentStream;
}
