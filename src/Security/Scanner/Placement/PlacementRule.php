<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Placement;

use Kumaro\Shield\Security\Scanner\Inventory\FileInventoryEntry;

/**
 * Suspicious-placement rule contract (M5.6 foundation).
 *
 * One deterministic metadata-only question per rule, answered
 * from the inventory entry alone: no content reads, no hashes,
 * no network, no DB, no symlinks followed. Rules are total —
 * hostile input yields null, never an exception — and mutually
 * independent: no rule's outcome may depend on another rule or
 * on registration order (the evaluator runs every rule on every
 * entry and merges by dedup key).
 */
interface PlacementRule
{
    /**
     * Stable machine ID (snake_case, e.g.
     * `executable_file_in_uploads`).
     */
    public function id(): string;

    /**
     * Evaluate one inventory entry: a placement observation, or
     * null when the rule does not fire.
     */
    public function evaluate(FileInventoryEntry $entry): ?PlacementObservation;
}
