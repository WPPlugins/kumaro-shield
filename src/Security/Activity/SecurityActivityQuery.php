<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Activity;

use Kumaro\Shield\Security\AbuseRuntime\AbuseEventTypes;
use Kumaro\Shield\Security\Event\Persistence\SecurityEventRepository;
use Kumaro\Shield\Security\Findings\FindingEventTypes;
use Kumaro\Shield\Security\Firewall\WafEventTypes;
use Kumaro\Shield\Security\ScanScheduling\ScanAuditEvents;

/**
 * Bounded security-activity query (WP1-B: F-29 basic WAF/abuse
 * surfacing).
 *
 * Read-only consumer of durable events: asks the repository for
 * the newest request-monitoring (WAF), abuse-detection, and
 * scan-lifecycle events only — filtering happens in the
 * database via recent_by_types(), never by scanning unrelated
 * history in PHP. The family filter and limit are fixed at
 * construction within hard bounds; no request value can widen
 * them. Viewing emits nothing.
 */
final class SecurityActivityQuery
{
    public const FAMILY_ALL   = 'all';
    public const FAMILY_WAF   = 'waf';
    public const FAMILY_ABUSE = 'abuse';
    public const FAMILY_SCAN  = 'scan';

    public const RECENT_EVENT_LIMIT = 20;

    public const MAX_EVENT_LIMIT = 50;

    /**
     * @var SecurityEventRepository
     */
    private $repository;

    /**
     * @var string
     */
    private $family;

    /**
     * @var int
     */
    private $limit;

    /**
     * @throws \InvalidArgumentException On unknown families or out-of-range limits.
     */
    public function __construct(
        SecurityEventRepository $repository,
        string $family = self::FAMILY_ALL,
        int $limit = self::RECENT_EVENT_LIMIT
    ) {
        if ($family !== self::FAMILY_ALL
            && $family !== self::FAMILY_WAF
            && $family !== self::FAMILY_ABUSE
            && $family !== self::FAMILY_SCAN
        ) {
            throw new \InvalidArgumentException('Unknown security activity family.');
        }

        if ($limit < 1 || $limit > self::MAX_EVENT_LIMIT) {
            throw new \InvalidArgumentException(
                sprintf('Activity limit must be between 1 and %d.', self::MAX_EVENT_LIMIT) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        $this->repository = $repository;
        $this->family     = $family;
        $this->limit      = $limit;
    }

    public function family(): string
    {
        return $this->family;
    }

    public function limit(): int
    {
        return $this->limit;
    }

    /**
     * @return array<int,string>
     */
    public static function types_for_family(string $family): array
    {
        $waf = [
            WafEventTypes::OBSERVED,
            WafEventTypes::RUNTIME_FAILED,
        ];

        $abuse = [
            AbuseEventTypes::SIGNAL_OBSERVED,
            AbuseEventTypes::THRESHOLD_OBSERVED,
        ];

        $scan = [
            ScanAuditEvents::SCAN_STARTED,
            ScanAuditEvents::SCAN_COMPLETED,
            ScanAuditEvents::SCAN_PARTIAL,
            ScanAuditEvents::SCAN_FAILED,
            ScanAuditEvents::SCAN_CANCELLED,
            ScanAuditEvents::SCAN_CONTINUATION_FAILED,
            FindingEventTypes::FINDING_ACKNOWLEDGED,
            FindingEventTypes::FINDING_REOPENED,
            FindingEventTypes::FINDING_RESOLVED,
        ];

        if ($family === self::FAMILY_WAF) {
            return $waf;
        }

        if ($family === self::FAMILY_ABUSE) {
            return $abuse;
        }

        if ($family === self::FAMILY_SCAN) {
            return $scan;
        }

        return array_merge($waf, $abuse, $scan);
    }

    /**
     * Newest-first security activity events, bounded by the fixed limit.
     *
     * @return \Kumaro\Shield\Security\Event\SecurityEvent[]
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On storage failure.
     */
    public function recent(): array
    {
        return $this->repository->recent_by_types(self::types_for_family($this->family), $this->limit);
    }
}
