<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Signature;

/**
 * Single-file forward stream behind StreamingContentReader.
 *
 * Lifecycle: pre-open stat (missing → DISAPPEARED, unreadable →
 * UNREADABLE, over-cap → TOO_LARGE before a single byte moves),
 * chunked `fread()` until EOF or cap, then a closing stat pair —
 * any size/mtime drift latches UNSTABLE. The handle owns its
 * resource and closes it exactly once (explicit close plus
 * destructor backstop); reads after a terminal state answer null
 * without touching the disk again.
 */
final class StreamingContentStream implements ContentStream
{
    /**
     * @var string
     */
    private $absolute_path;

    /**
     * @var int
     */
    private $max_bytes;

    /**
     * @var resource|null
     */
    private $handle;

    /**
     * @var string
     */
    private $status;

    /**
     * @var int
     */
    private $bytes_read = 0;

    /**
     * @var int|null
     */
    private $size_before;

    /**
     * @var int|null
     */
    private $mtime_before;

    /**
     * @var bool
     */
    private $closed = false;

    public function __construct(string $absolute_path, int $max_bytes)
    {
        $this->absolute_path = $absolute_path;
        $this->max_bytes     = $max_bytes;

        $size  = @filesize($absolute_path);
        $mtime = @filemtime($absolute_path);

        if (!is_int($size)) {
            if (@file_exists($absolute_path) !== true) {
                $this->status = self::DISAPPEARED;
            } else {
                $this->status = self::UNREADABLE;
            }

            $this->handle       = null;
            $this->size_before  = null;
            $this->mtime_before = is_int($mtime) ? $mtime : null;

            return;
        }

        if ($size > $max_bytes) {
            $this->status       = self::TOO_LARGE;
            $this->handle       = null;
            $this->size_before  = $size;
            $this->mtime_before = is_int($mtime) ? $mtime : null;

            return;
        }

        $handle = @fopen($absolute_path, 'rb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- WP_Filesystem cannot express bounded chunked streaming with byte caps and guarded close; read-only (rb) chunked read of an authorized absolute scan path for signature matching.

        if (!is_resource($handle)) {
            if (@file_exists($absolute_path) !== true) {
                $this->status = self::DISAPPEARED;
            } else {
                $this->status = self::UNREADABLE;
            }

            $this->handle       = null;
            $this->size_before  = $size;
            $this->mtime_before = is_int($mtime) ? $mtime : null;

            return;
        }

        $this->handle       = $handle;
        $this->status       = self::STREAMING;
        $this->size_before  = $size;
        $this->mtime_before = is_int($mtime) ? $mtime : null;
    }

    public function __destruct()
    {
        $this->close();
    }

    public function next_chunk(): ?string
    {
        if ($this->closed || $this->status !== self::STREAMING || !is_resource($this->handle)) {
            return null;
        }

        $handle = $this->handle;

        if (feof($handle)) {
            $this->finish();

            return null;
        }

        $chunk = fread($handle, StreamingContentReader::CHUNK_BYTES); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- WP_Filesystem cannot express bounded chunked streaming with byte caps and guarded close; read-only (rb) chunked read of an authorized absolute scan path for signature matching.

        if (!is_string($chunk)) {
            $this->status = self::UNREADABLE;
            $this->close_handle();

            return null;
        }

        if ($chunk === '') {
            $this->finish();

            return null;
        }

        $this->bytes_read += strlen($chunk);

        if ($this->bytes_read > $this->max_bytes) {
            // Grew past the cap mid-stream (or the pre-stat
            // lied): stop here, never a full read.
            $this->status = self::TOO_LARGE;
            $this->close_handle();

            return null;
        }

        return $chunk;
    }

    public function status(): string
    {
        return $this->status;
    }

    public function bytes_read(): int
    {
        return $this->bytes_read;
    }

    public function close(): void
    {
        if ($this->closed) {
            return;
        }

        $this->closed = true;
        $this->close_handle();
    }

    /**
     * Clean EOF reached: prove the bytes were stable across the
     * read before trusting them.
     */
    private function finish(): void
    {
        $size_after  = @filesize($this->absolute_path);
        $mtime_after = @filemtime($this->absolute_path);

        $this->close_handle();

        if ($size_after !== $this->size_before) {
            $this->status = self::UNSTABLE;

            return;
        }

        if (is_int($this->mtime_before) && is_int($mtime_after) && $mtime_after !== $this->mtime_before) {
            $this->status = self::UNSTABLE;

            return;
        }

        $this->status = self::END;
    }

    private function close_handle(): void
    {
        if (is_resource($this->handle)) {
            fclose($this->handle); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- WP_Filesystem cannot express bounded chunked streaming with byte caps and guarded close; read-only (rb) chunked read of an authorized absolute scan path for signature matching.
        }

        $this->handle = null;
    }
}
