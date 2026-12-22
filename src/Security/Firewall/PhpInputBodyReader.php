<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Single bounded raw-body-stream reader (M6.2, §52).
 *
 * The only production class allowed to touch the raw input
 * stream, and only through the adapter. Reads once, up to
 * max_bytes + 1 probe byte (the probe detects truncation
 * without retaining the excess). The stream handle is closed
 * immediately; a second read() returns the buffered result,
 * never a second stream read.
 */
final class PhpInputBodyReader implements BodyReader
{
    /**
     * @var int
     */
    private $max_bytes;

    /**
     * @var string|null Null until the single read happens.
     */
    private $buffered;

    /**
     * @var bool
     */
    private $was_truncated;

    public function __construct(int $max_bytes)
    {
        if ($max_bytes < 1) {
            throw new \InvalidArgumentException('Body reader bounds must be positive.');
        }

        $this->max_bytes     = $max_bytes;
        $this->buffered      = null;
        $this->was_truncated = false;
    }

    public function read(): string
    {
        if (is_string($this->buffered)) {
            return $this->buffered;
        }

        $handle = @fopen('php://input', 'rb');

        if (!is_resource($handle)) {
            $this->buffered = '';

            return '';
        }

        // Probe one byte past the bound: reaching it proves
        // truncation without retaining the excess.
        $to_read = $this->max_bytes + 1;

        if ($to_read < 2) {
            $to_read = 2;
        }

        $chunk = fread($handle, $to_read); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- WP_Filesystem offers whole-read get_contents() only and no php://input access; this is the single bounded stdin read (max+1 probe byte, handle closed immediately, result buffered).

        fclose($handle); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- WP_Filesystem offers whole-read get_contents() only and no php://input access; this is the single bounded stdin read (max+1 probe byte, handle closed immediately, result buffered).

        if (!is_string($chunk)) {
            $this->buffered = '';

            return '';
        }

        if (strlen($chunk) > $this->max_bytes) {
            $this->was_truncated = true;
            $chunk               = substr($chunk, 0, $this->max_bytes);
        }

        $this->buffered = $chunk;

        return $chunk;
    }

    public function truncated(): bool
    {
        if (!is_string($this->buffered)) {
            $this->read();
        }

        return $this->was_truncated;
    }
}
