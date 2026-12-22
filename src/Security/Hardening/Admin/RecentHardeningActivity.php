<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

use Kumaro\Shield\Security\Event\Persistence\PersistenceException;
use Kumaro\Shield\Security\Event\Persistence\SecurityEventRepository;
use Kumaro\Shield\Security\Hardening\Execution\HardeningExecutionEventTypes;
use Kumaro\Shield\Security\Hardening\ManualRemediation\HardeningManualRemediationEventTypes;
use Kumaro\Shield\Security\Hardening\Review\HardeningRecoveryReviewEventTypes;

/**
 * Bounded hardening-activity query for the M4.8 operations view.
 *
 * Read-only consumer of durable M2 events: asks the repository for
 * the newest hardening-typed events only (filtering happens in the
 * database via recent_by_types() — never by scanning unrelated
 * history in PHP). Authentication and any other families are never
 * queried here, so they can never appear in the hardening section.
 * The limit is fixed at construction and clamped to a hard upper
 * bound; no request value can widen it. Emits nothing — viewing
 * activity must never create security events. Storage failures
 * propagate so the view service can degrade to a generic notice
 * while other sections keep working.
 */
final class RecentHardeningActivity
{
    /**
     * Operational view size: recent hardening events shown.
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
        HardeningExecutionEventTypes::REMEDIATION_APPLIED,
        HardeningExecutionEventTypes::REMEDIATION_FAILED,
        HardeningExecutionEventTypes::REMEDIATION_ROLLED_BACK,
        HardeningExecutionEventTypes::REMEDIATION_ROLLBACK_FAILED,
        HardeningRecoveryReviewEventTypes::RECOVERY_REVIEW_RESOLVED,
        HardeningManualRemediationEventTypes::REMEDIATION_OPENED,
        HardeningManualRemediationEventTypes::REMEDIATION_IN_PROGRESS,
        HardeningManualRemediationEventTypes::REMEDIATION_VERIFIED_RESOLVED,
        HardeningManualRemediationEventTypes::REMEDIATION_CLOSED_NO_CHANGE,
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
                sprintf('Hardening activity limit must be between 1 and %d.', self::MAX_EVENT_LIMIT) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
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
     * Newest-first hardening events, bounded by the fixed limit.
     *
     * @return \Kumaro\Shield\Security\Event\SecurityEvent[]
     * @throws PersistenceException On storage failure or corrupt rows.
     */
    public function recent(): array
    {
        return $this->repository->recent_by_types(self::EVENT_TYPES, $this->limit);
    }
}
