<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Reference;

/**
 * Narrow HTTP transport outcome (M5.4 foundation).
 */
final class HttpResponse
{
    /**
     * @var int HTTP status code, or 0 for transport failure.
     */
    private $status_code;

    /**
     * @var string|null Response body (unvalidated at this layer).
     */
    private $body;

    /**
     * @var string|null Bounded transport error code (no dumps).
     */
    private $transport_error;

    private function __construct(int $status_code, ?string $body, ?string $transport_error)
    {
        $this->status_code     = $status_code;
        $this->body            = $body;
        $this->transport_error = $transport_error;
    }

    /**
     * @throws \InvalidArgumentException On malformed outcomes.
     */
    public static function create(int $status_code, ?string $body, ?string $transport_error): self
    {
        if ($status_code < 0 || $status_code > 599) {
            throw new \InvalidArgumentException('Invalid HTTP status code.');
        }

        if ($transport_error !== null && $body !== null) {
            throw new \InvalidArgumentException('Transport errors carry no body.');
        }

        if ($transport_error !== null && $transport_error === '') {
            throw new \InvalidArgumentException('Transport error must not be empty.');
        }

        return new self($status_code, $body, $transport_error);
    }

    public static function from_transport_error(string $code): self
    {
        return self::create(0, null, $code);
    }

    public function status_code(): int
    {
        return $this->status_code;
    }

    public function body(): ?string
    {
        return $this->body;
    }

    public function transport_error(): ?string
    {
        return $this->transport_error;
    }

    public function is_transport_error(): bool
    {
        return $this->transport_error !== null;
    }
}
