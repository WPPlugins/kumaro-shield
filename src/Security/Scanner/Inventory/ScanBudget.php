<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Inventory;

/**
 * Immutable resource budget for one inventory walk (M5.2 foundation).
 *
 * Exhaustion never reports success: the walker converts any limit
 * hit into PARTIAL with a limit reason (M5.1: a budget stop must not
 * render as clean). Dimensions cover entry count, directory count
 * and depth; wall-clock budgeting is deferred to scan-run
 * orchestration (M5.3), where a clock can be injected properly.
 *
 * Initial defaults (rationale, not commercial promises):
 * - 50,000 entries: WordPress core ships ~3k files; small/medium
 *   sites with plugins/themes/uploads land in the 10–50k range, so
 *   the default completes them while capping pathological trees
 *   (vendor dumps, cache explosions, generated storms).
 * - 15,000 directories: far above legitimate WP depth/breadth
 *   (~hundreds), far below million-dir DoS shapes.
 * - Depth 32: legitimate WordPress nesting stays under ~10 levels;
 *   32 absorbs exotic-but-valid layouts while stopping `a/a/a/…`
 *   recursion attacks without deep PHP call stacks (the walker is
 *   iterative regardless).
 */
final class ScanBudget
{
    public const DEFAULT_MAX_ENTRIES     = 50000;
    public const DEFAULT_MAX_DIRECTORIES = 15000;
    public const DEFAULT_MAX_DEPTH       = 32;

    /**
     * @var int
     */
    private $max_entries;

    /**
     * @var int
     */
    private $max_directories;

    /**
     * @var int
     */
    private $max_depth;

    private function __construct(int $max_entries, int $max_directories, int $max_depth)
    {
        $this->max_entries     = $max_entries;
        $this->max_directories = $max_directories;
        $this->max_depth       = $max_depth;
    }

    public static function defaults(): self
    {
        return new self(
            self::DEFAULT_MAX_ENTRIES,
            self::DEFAULT_MAX_DIRECTORIES,
            self::DEFAULT_MAX_DEPTH
        );
    }

    /**
     * @throws \InvalidArgumentException On non-positive budgets.
     */
    public static function create(int $max_entries, int $max_directories, int $max_depth): self
    {
        if ($max_entries < 1 || $max_directories < 1 || $max_depth < 1) {
            throw new \InvalidArgumentException('Scan budgets must be positive integers.');
        }

        return new self($max_entries, $max_directories, $max_depth);
    }

    public function max_entries(): int
    {
        return $this->max_entries;
    }

    public function max_directories(): int
    {
        return $this->max_directories;
    }

    public function max_depth(): int
    {
        return $this->max_depth;
    }
}
