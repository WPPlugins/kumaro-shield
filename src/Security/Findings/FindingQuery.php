<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

/**
 * Bounded finding list query (M5.9 foundation).
 *
 * Filters are allowlisted values only (status, severity, source
 * type, zone); sort is an allowlisted column+direction pair
 * defaulting to last_seen_at DESC, id DESC; pagination is
 * bounded (limit 1-100, offset >= 0). No raw order/sort input
 * ever reaches SQL: the SQL repository maps these validated
 * fields onto fixed statement shapes with bound values.
 */
final class FindingQuery
{
    public const MIN_LIMIT = 1;
    public const MAX_LIMIT = 100;

    public const SORT_LAST_SEEN_DESC = 'last_seen_desc';
    public const SORT_LAST_SEEN_ASC  = 'last_seen_asc';
    public const SORT_ID_DESC        = 'id_desc';
    public const SORT_ID_ASC         = 'id_asc';

    /**
     * @var string|null
     */
    private $status;

    /**
     * @var string|null
     */
    private $severity;

    /**
     * @var string|null
     */
    private $source_type;

    /**
     * @var string|null
     */
    private $zone;

    /**
     * @var int
     */
    private $limit;

    /**
     * @var int
     */
    private $offset;

    /**
     * @var string
     */
    private $sort;

    private function __construct()
    {
    }

    /**
     * @throws \InvalidArgumentException On malformed queries.
     */
    public static function create(
        ?string $status = null,
        ?string $severity = null,
        ?string $source_type = null,
        ?string $zone = null,
        int $limit = 20,
        int $offset = 0,
        string $sort = self::SORT_LAST_SEEN_DESC
    ): self {
        if ($status !== null) {
            FindingStatus::assert_valid($status);
        }

        if ($severity !== null
            && ($severity !== 'high' && $severity !== 'medium' && $severity !== 'low')) {
            throw new \InvalidArgumentException('Finding severity filter must be high, medium, low, or null.');
        }

        if ($source_type !== null) {
            FindingSourceType::assert_valid($source_type);
        }

        if ($zone !== null && $zone === '') {
            throw new \InvalidArgumentException('Finding zone filter must be a string or null.');
        }

        if ($limit < self::MIN_LIMIT || $limit > self::MAX_LIMIT) {
            throw new \InvalidArgumentException('Finding list limit must be 1-100.');
        }

        if ($offset < 0) {
            throw new \InvalidArgumentException('Finding list offset must be non-negative.');
        }

        if ($sort !== self::SORT_LAST_SEEN_DESC
            && $sort !== self::SORT_LAST_SEEN_ASC
            && $sort !== self::SORT_ID_DESC
            && $sort !== self::SORT_ID_ASC) {
            throw new \InvalidArgumentException('Invalid finding sort.');
        }

        $instance = new self();
        $instance->status      = $status;
        $instance->severity    = $severity;
        $instance->source_type = $source_type;
        $instance->zone        = $zone;
        $instance->limit       = $limit;
        $instance->offset      = $offset;
        $instance->sort        = $sort;

        return $instance;
    }

    /**
     * @return string|null
     */
    public function status()
    {
        return $this->status;
    }

    /**
     * @return string|null
     */
    public function severity()
    {
        return $this->severity;
    }

    /**
     * @return string|null
     */
    public function source_type()
    {
        return $this->source_type;
    }

    /**
     * @return string|null
     */
    public function zone()
    {
        return $this->zone;
    }

    public function limit(): int
    {
        return $this->limit;
    }

    public function offset(): int
    {
        return $this->offset;
    }

    public function sort(): string
    {
        return $this->sort;
    }
}
