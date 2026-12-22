<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Signature;

/**
 * Bounded content-stream contract (M5.7 foundation).
 *
 * A forward-only 64 KiB-chunk cursor over exactly one absolute
 * path: `next_chunk()` returns the next bytes or null at a clean
 * end; `status()` reports the terminal condition once known.
 * The stream never buffers the whole file (peak memory stays near
 * one chunk plus matcher overlap, no matter the file size), never
 * seeks backwards, and never outlives its `close()`.
 *
 * Statuses: STREAMING (more chunks may follow), END (clean EOF
 * with stable pre/post metadata), TOO_LARGE (hard per-file cap
 * hit — stopped, never a full read), UNREADABLE (open/read
 * failure), DISAPPEARED (vanished mid-read), UNSTABLE (size or
 * mtime drifted across the read — bytes untrustworthy, discard).
 * Every non-END status carries zero trust: matchers must drop
 * partial evidence on anything but END.
 */
interface ContentStream
{
    public const STREAMING   = 'streaming';
    public const END         = 'end';
    public const TOO_LARGE   = 'too_large';
    public const UNREADABLE  = 'unreadable';
    public const DISAPPEARED = 'disappeared';
    public const UNSTABLE    = 'unstable';

    /**
     * Next chunk bytes, or null on end-of-stream or terminal
     * failure (consult status() to tell which).
     */
    public function next_chunk(): ?string;

    /**
     * Current status (STREAMING until a terminal state latches).
     */
    public function status(): string;

    /**
     * Total bytes handed out so far (honest budget accounting,
     * including bytes later discarded as unstable).
     */
    public function bytes_read(): int;

    public function close(): void;
}
