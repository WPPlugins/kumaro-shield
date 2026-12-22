<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

/**
 * Bounded finding listing page (M5.9 foundation).
 *
 * Items are validated Finding snapshots plus the total matching
 * count for the query (so callers can paginate without a second
 * unbounded query). The page never carries more than the
 * query limit.
 */
final class FindingPage
{
    /**
     * @var Finding[]
     */
    private $items;

    /**
     * @var int
     */
    private $total;

    /**
     * @var int
     */
    private $limit;

    /**
     * @var int
     */
    private $offset;

    private function __construct()
    {
    }

    /**
     * @param array<array-key,mixed> $items
     * @throws \InvalidArgumentException On malformed pages.
     */
    public static function create(array $items, int $total, int $limit, int $offset): self
    {
        if ($total < 0 || $limit < 1 || $offset < 0) {
            throw new \InvalidArgumentException('Finding page counters must be non-negative with a positive limit.');
        }

        $clean = [];

        foreach ($items as $item) {
            if (!$item instanceof Finding) {
                throw new \InvalidArgumentException('Finding pages carry findings.');
            }

            $clean[] = $item;
        }

        if (count($clean) > $limit) {
            throw new \InvalidArgumentException('Finding page must not exceed its limit.');
        }

        $instance = new self();
        $instance->items  = $clean;
        $instance->total  = $total;
        $instance->limit  = $limit;
        $instance->offset = $offset;

        return $instance;
    }

    /**
     * @return Finding[]
     */
    public function items(): array
    {
        return $this->items;
    }

    public function total(): int
    {
        return $this->total;
    }

    public function limit(): int
    {
        return $this->limit;
    }

    public function offset(): int
    {
        return $this->offset;
    }
}
