<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Explicit-string body reader (M6.2).
 *
 * Test and port implementation: the caller supplies already-held
 * bytes (never superglobals), truncated once to the bound at
 * construction. No I/O of any kind.
 */
final class StringBodyReader implements BodyReader
{
    /**
     * @var string
     */
    private $body;

    /**
     * @var bool
     */
    private $was_truncated;

    public function __construct(string $body, int $max_bytes)
    {
        if ($max_bytes < 1) {
            throw new \InvalidArgumentException('Body reader bounds must be positive.');
        }

        if (strlen($body) > $max_bytes) {
            $this->body          = substr($body, 0, $max_bytes);
            $this->was_truncated = true;

            return;
        }

        $this->body          = $body;
        $this->was_truncated = false;
    }

    public function read(): string
    {
        return $this->body;
    }

    public function truncated(): bool
    {
        return $this->was_truncated;
    }
}
