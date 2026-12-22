<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Immutable bounded ephemeral inspection surface (M6.3 foundation).
 *
 * The value side of request inspection: what RequestContext
 * deliberately withholds (parameter values, header values, JSON
 * leaves) is gathered here, in memory only, for exactly one
 * evaluation. Sources are never flattened — every value carries
 * its source, key identity, and representation — and sensitive
 * values never arrive at all (withheld by the provider, not
 * redacted after the fact). The surface carries its own
 * completeness so intake exhaustion is visible, never silent.
 */
final class InspectionSurface
{
    /**
     * @var array<int,InspectionValue>
     */
    private $values;

    /**
     * @var InspectionCompleteness
     */
    private $completeness;

    /**
     * @param array<int,InspectionValue> $values
     */
    public function __construct(array $values, InspectionCompleteness $completeness)
    {
        $this->values       = array_values($values);
        $this->completeness = $completeness;
    }

    public static function empty(): self
    {
        return new self([], InspectionCompleteness::complete());
    }

    public function count(): int
    {
        return count($this->values);
    }

    /**
     * @return array<int,InspectionValue>
     */
    public function values(): array
    {
        return $this->values;
    }

    /**
     * Values for one source, optionally narrowed to one
     * representation. Narrowing is how rules honor their
     * declared targets instead of scanning everything.
     *
     * @throws \InvalidArgumentException On unknown source or representation.
     * @return array<int,InspectionValue>
     */
    public function values_for(string $source, ?string $representation = null): array
    {
        if (!RequestSource::is_valid($source)) {
            throw new \InvalidArgumentException('Unknown inspection source.');
        }

        if ($representation !== null && !RequestRepresentation::is_valid($representation)) {
            throw new \InvalidArgumentException('Unknown inspection representation.');
        }

        $matched = [];

        foreach ($this->values as $value) {
            if ($value->source() !== $source) {
                continue;
            }

            if ($representation !== null && $value->representation() !== $representation) {
                continue;
            }

            $matched[] = $value;
        }

        return $matched;
    }

    public function completeness(): InspectionCompleteness
    {
        return $this->completeness;
    }
}
