<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Heuristic;

/**
 * Immutable bounded heuristic registry (M5.8 foundation).
 *
 * A closed, auditable characteristic set: unique IDs (hence
 * unique ID+revision in v1), at most 128 definitions,
 * deterministic evaluation order (sorted by ID at construction
 * — scan results never depend on insertion order), and no
 * callbacks of any kind (definitions are data; the streaming
 * analyzer interprets exactly the v1 feature families). v1
 * admits builtin provenance only, so remote feeds and custom
 * patterns are rejected at the gate rather than stored as
 * aspirations.
 */
final class HeuristicRegistry
{
    public const MAX_HEURISTICS = 128;

    /**
     * @var HeuristicDefinition[]
     */
    private $heuristics;

    /**
     * @param HeuristicDefinition[] $heuristics
     */
    private function __construct(array $heuristics)
    {
        $this->heuristics = $heuristics;
    }

    /**
     * @param array<array-key,mixed> $heuristics
     *
     * @throws \InvalidArgumentException On registry violations.
     */
    public static function create(array $heuristics): self
    {
        if ($heuristics === [] || count($heuristics) > self::MAX_HEURISTICS) {
            throw new \InvalidArgumentException('Registry must carry 1-128 heuristics.');
        }

        $clean = [];
        $seen  = [];

        foreach (array_values($heuristics) as $heuristic) {
            if (!$heuristic instanceof HeuristicDefinition) {
                throw new \InvalidArgumentException('Registry carries heuristic definitions.');
            }

            if (isset($seen[$heuristic->id()])) {
                throw new \InvalidArgumentException('Heuristic IDs must be unique.');
            }

            $seen[$heuristic->id()] = true;
            $clean[]                = $heuristic;
        }

        usort($clean, function (HeuristicDefinition $first, HeuristicDefinition $second): int {
            return strcmp($first->id(), $second->id());
        });

        return new self($clean);
    }

    /**
     * @return HeuristicDefinition[] Deterministic ID order.
     */
    public function heuristics(): array
    {
        return $this->heuristics;
    }

    public function count(): int
    {
        return count($this->heuristics);
    }
}
