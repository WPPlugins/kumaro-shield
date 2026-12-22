<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Journal;

/**
 * Fixed-day journal retention policy (M4.4 foundation).
 *
 * Default 180 days: recovery evidence lives an order of
 * magnitude longer than ordinary 60-day security events —
 * hardening changes are rare and their provenance stays
 * relevant across longer incident reviews — while still
 * bounding table growth. One uniform horizon for all
 * outcomes; incomplete records are excluded from pruning by
 * the repository itself, never by this policy.
 */
final class FixedDayJournalRetentionPolicy implements HardeningJournalRetentionPolicy
{
    public const DEFAULT_DAYS = 180;

    /**
     * @var int
     */
    private $days;

    /**
     * @throws \InvalidArgumentException On non-positive durations.
     */
    public function __construct(int $days = self::DEFAULT_DAYS)
    {
        if ($days < 1) {
            throw new \InvalidArgumentException('Journal retention duration must be at least 1 day.');
        }

        $this->days = $days;
    }

    public function cutoff(\DateTimeImmutable $now): \DateTimeImmutable
    {
        return $now->sub(new \DateInterval('P' . $this->days . 'D'))
            ->setTimezone(new \DateTimeZone('UTC'));
    }

    public function days(): int
    {
        return $this->days;
    }
}
