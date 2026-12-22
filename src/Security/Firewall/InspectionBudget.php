<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Immutable inspection budget snapshot (M6.2).
 *
 * Holds the ceilings one context build may consume. No mutable or
 * global counters exist: parsers receive this object, compare, and
 * report exhaustion through InspectionCompleteness instead of
 * mutating shared state. Limits are architecture constants by
 * default; create() allows narrowed test budgets (never widened
 * past the architecture ceilings by production code).
 */
final class InspectionBudget
{
    /**
     * @var int
     */
    private $max_query_bytes;

    /**
     * @var int
     */
    private $max_header_bytes;

    /**
     * @var int
     */
    private $max_body_bytes;

    /**
     * @var int
     */
    private $max_parameter_count;

    /**
     * @var int
     */
    private $max_parameter_value_bytes;

    /**
     * @var int
     */
    private $max_json_depth;

    /**
     * @var int
     */
    private $max_decode_passes;

    private function __construct(
        int $max_query_bytes,
        int $max_header_bytes,
        int $max_body_bytes,
        int $max_parameter_count,
        int $max_parameter_value_bytes,
        int $max_json_depth,
        int $max_decode_passes
    ) {
        $this->max_query_bytes           = $max_query_bytes;
        $this->max_header_bytes          = $max_header_bytes;
        $this->max_body_bytes            = $max_body_bytes;
        $this->max_parameter_count       = $max_parameter_count;
        $this->max_parameter_value_bytes = $max_parameter_value_bytes;
        $this->max_json_depth            = $max_json_depth;
        $this->max_decode_passes         = $max_decode_passes;
    }

    public static function defaults(): self
    {
        return new self(
            FirewallBounds::MAX_QUERY_BYTES,
            FirewallBounds::MAX_HEADER_BYTES_INSPECTED,
            FirewallBounds::MAX_BODY_BYTES_INSPECTED,
            FirewallBounds::MAX_PARAMETER_COUNT,
            FirewallBounds::MAX_PARAMETER_VALUE_BYTES,
            FirewallBounds::MAX_JSON_DEPTH,
            FirewallBounds::MAX_DECODE_PASSES
        );
    }

    /**
     * Narrowed budget (tests/ports). Values must be positive and
     * must not exceed the architecture ceilings.
     *
     * @throws \InvalidArgumentException On non-positive or over-ceiling values.
     */
    public static function create(
        int $max_query_bytes,
        int $max_header_bytes,
        int $max_body_bytes,
        int $max_parameter_count,
        int $max_parameter_value_bytes,
        int $max_json_depth,
        int $max_decode_passes
    ): self {
        $pairs = [
            [$max_query_bytes, FirewallBounds::MAX_QUERY_BYTES],
            [$max_header_bytes, FirewallBounds::MAX_HEADER_BYTES_INSPECTED],
            [$max_body_bytes, FirewallBounds::MAX_BODY_BYTES_INSPECTED],
            [$max_parameter_count, FirewallBounds::MAX_PARAMETER_COUNT],
            [$max_parameter_value_bytes, FirewallBounds::MAX_PARAMETER_VALUE_BYTES],
            [$max_json_depth, FirewallBounds::MAX_JSON_DEPTH],
            [$max_decode_passes, FirewallBounds::MAX_DECODE_PASSES],
        ];

        foreach ($pairs as $pair) {
            if ($pair[0] < 1 || $pair[0] > $pair[1]) {
                throw new \InvalidArgumentException('Inspection budgets must be positive and within architecture ceilings.');
            }
        }

        return new self(
            $max_query_bytes,
            $max_header_bytes,
            $max_body_bytes,
            $max_parameter_count,
            $max_parameter_value_bytes,
            $max_json_depth,
            $max_decode_passes
        );
    }

    public function max_query_bytes(): int
    {
        return $this->max_query_bytes;
    }

    public function max_header_bytes(): int
    {
        return $this->max_header_bytes;
    }

    public function max_body_bytes(): int
    {
        return $this->max_body_bytes;
    }

    public function max_parameter_count(): int
    {
        return $this->max_parameter_count;
    }

    public function max_parameter_value_bytes(): int
    {
        return $this->max_parameter_value_bytes;
    }

    public function max_json_depth(): int
    {
        return $this->max_json_depth;
    }

    public function max_decode_passes(): int
    {
        return $this->max_decode_passes;
    }
}
