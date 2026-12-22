<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

use Kumaro\Shield\Security\Event\Persistence\PersistenceException;
use Kumaro\Shield\Security\Event\Persistence\SecurityEventRepository;
use Kumaro\Shield\Security\Event\SecurityEvent;

/**
 * Bounded authentication-activity query for the M3.4 status view.
 *
 * Read-only consumer of durable M2 events: asks the repository for
 * the newest authentication-typed events only (filtering happens in
 * the database via recent_by_types() — never by scanning unrelated
 * history in PHP). The limit is fixed at construction and clamped to
 * a hard upper bound; no request value can widen it, and pagination
 * is deliberately absent (full browsing belongs to later dashboard
 * milestones). Emits nothing — viewing activity must never create
 * security events. Storage failures propagate so the settings page
 * can degrade to a generic notice while controls keep working.
 */
final class RecentAuthenticationActivity
{
    /**
     * Operational view size: recent authentication events shown.
     */
    public const RECENT_EVENT_LIMIT = 20;

    /**
     * Hard upper bound for any activity query through this service.
     */
    public const MAX_EVENT_LIMIT = 50;

    /**
     * @var array<int,string>
     */
    public const EVENT_TYPES = [
        AuthenticationEventTypes::LOGIN_FAILED,
        AuthenticationEventTypes::FAILURE_THRESHOLD,
        AuthenticationEventTypes::SOURCE_TEMPORARILY_LOCKED,
    ];

    /**
     * @var SecurityEventRepository
     */
    private $repository;

    /**
     * @var int
     */
    private $limit;

    /**
     * @throws \InvalidArgumentException When $limit is outside 1..MAX_EVENT_LIMIT.
     */
    public function __construct(SecurityEventRepository $repository, int $limit = self::RECENT_EVENT_LIMIT)
    {
        if ($limit < 1 || $limit > self::MAX_EVENT_LIMIT) {
            throw new \InvalidArgumentException(
                sprintf('Activity limit must be between 1 and %d.', self::MAX_EVENT_LIMIT) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        $this->repository = $repository;
        $this->limit      = $limit;
    }

    public function limit(): int
    {
        return $this->limit;
    }

    /**
     * Newest-first authentication events, bounded by the fixed limit.
     *
     * @return SecurityEvent[]
     * @throws PersistenceException On storage failure or corrupt rows.
     */
    public function recent(): array
    {
        return $this->repository->recent_by_types(self::EVENT_TYPES, $this->limit);
    }
}
