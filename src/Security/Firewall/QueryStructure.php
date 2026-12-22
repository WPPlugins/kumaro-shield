<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Privacy-safe raw-query structure view (M6.2).
 *
 * PHP's $_GET flattening erases duplicate-parameter evidence, so a
 * bounded raw-query parser runs alongside it. This object retains
 * presence, length, parameter count, key names (bounded), and
 * duplicate-key evidence — never values. RAW_QUERY_PERSISTENCE =
 * DENIED: the raw query string itself is inspected ephemerally and
 * dropped, so secrets in `password=…&token=…&nonce=…` cannot reach
 * context serialization, logs, or events.
 */
final class QueryStructure
{
    /**
     * @var bool
     */
    private $present;

    /**
     * @var int
     */
    private $raw_length;

    /**
     * @var int
     */
    private $parameter_count;

    /**
     * @var array<int,string>
     */
    private $keys;

    /**
     * @var bool
     */
    private $keys_truncated;

    /**
     * @var bool
     */
    private $has_duplicates;

    /**
     * @var int
     */
    private $duplicate_count;

    /**
     * @var array<int,string>
     */
    private $duplicate_keys;

    /**
     * @var bool
     */
    private $valid_shape;

    /**
     * @param array<int,string> $keys
     * @param array<int,string> $duplicate_keys
     */
    public function __construct(
        bool $present,
        int $raw_length,
        int $parameter_count,
        array $keys,
        bool $keys_truncated,
        bool $has_duplicates,
        int $duplicate_count,
        array $duplicate_keys,
        bool $valid_shape
    ) {
        $this->present          = $present;
        $this->raw_length       = $raw_length;
        $this->parameter_count  = $parameter_count;
        $this->keys             = $keys;
        $this->keys_truncated   = $keys_truncated;
        $this->has_duplicates   = $has_duplicates;
        $this->duplicate_count  = $duplicate_count;
        $this->duplicate_keys   = $duplicate_keys;
        $this->valid_shape      = $valid_shape;
    }

    public static function absent(): self
    {
        return new self(false, 0, 0, [], false, false, 0, [], true);
    }

    /**
     * @param mixed $raw Untrusted raw query input (non-string → invalid shape).
     */
    public static function from_raw($raw): self
    {
        return QueryParser::parse($raw, InspectionBudget::defaults());
    }

    public function present(): bool
    {
        return $this->present;
    }

    public function raw_length(): int
    {
        return $this->raw_length;
    }

    public function parameter_count(): int
    {
        return $this->parameter_count;
    }

    /**
     * @return array<int,string> Bounded decoded key names (no values).
     */
    public function keys(): array
    {
        return $this->keys;
    }

    public function keys_truncated(): bool
    {
        return $this->keys_truncated;
    }

    public function has_duplicates(): bool
    {
        return $this->has_duplicates;
    }

    public function duplicate_count(): int
    {
        return $this->duplicate_count;
    }

    /**
     * @return array<int,string> Bounded list of repeated key names.
     */
    public function duplicate_keys(): array
    {
        return $this->duplicate_keys;
    }

    public function valid_shape(): bool
    {
        return $this->valid_shape;
    }
}
