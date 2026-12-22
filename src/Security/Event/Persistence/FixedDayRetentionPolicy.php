<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Event\Persistence;

/**
 * Fixed-day retention policy (M2.2 foundation).
 *
 * Default 60 days: the midpoint of the reasonable 30–90 day window
 * for ordinary security events — long enough for incident
 * forensics on typical small sites, short enough to bound table
 * growth and privacy exposure. One uniform policy for all
 * severities (no evidence yet for tiering); severity-specific
 * retention can arrive when reporting needs prove it.
 */
final class FixedDayRetentionPolicy implements SecurityEventRetentionPolicy
{
    public const DEFAULT_DAYS = 60;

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
            throw new \InvalidArgumentException('Retention duration must be at least 1 day.');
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
