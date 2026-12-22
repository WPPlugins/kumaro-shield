<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

use Kumaro\Shield\Security\Event\SecurityEvent;
use Kumaro\Shield\Security\Event\SecurityEventDispatcher;
use Kumaro\Shield\Security\Event\SecurityEventType;
use Kumaro\Shield\Security\Event\Severity;

/**
 * Finding audit recorder (M5.9 foundation).
 *
 * Emits M2 audit events for durable review transitions only:
 * acknowledgement, reopening, and resolution summaries (one
 * event per resolve_absent call that resolved rows — never one
 * per finding, never per scan recurrence). Review transitions
 * are security-relevant; re-observations are not.
 *
 * Dispatch failures propagate as FindingAuditException; the
 * service converts those into a degraded audit flag without
 * touching the durable finding row.
 */
final class FindingAuditRecorder
{
    public const SOURCE = 'findings';

    /**
     * @var SecurityEventDispatcher
     */
    private $dispatcher;

    public function __construct(SecurityEventDispatcher $dispatcher)
    {
        $this->dispatcher = $dispatcher;
    }

    /**
     * @throws FindingAuditException When the event cannot be dispatched.
     */
    public function record_acknowledged(Finding $finding): void
    {
        $this->dispatch(
            FindingEventTypes::FINDING_ACKNOWLEDGED,
            [
                'finding_id'  => $finding->id(),
                'fingerprint' => $finding->fingerprint(),
                'source_type' => $finding->source_type(),
            ]
        );
    }

    /**
     * @throws FindingAuditException When the event cannot be dispatched.
     */
    public function record_reopened(Finding $finding): void
    {
        $this->dispatch(
            FindingEventTypes::FINDING_REOPENED,
            [
                'finding_id'  => $finding->id(),
                'fingerprint' => $finding->fingerprint(),
                'source_type' => $finding->source_type(),
            ]
        );
    }

    /**
     * @throws FindingAuditException When the event cannot be dispatched.
     */
    public function record_resolved_summary(string $source_type, int $resolved, string $scope): void
    {
        FindingSourceType::assert_valid($source_type);

        $this->dispatch(
            FindingEventTypes::FINDING_RESOLVED,
            [
                'source_type' => $source_type,
                'resolved'    => $resolved,
                'scope'       => $scope,
            ]
        );
    }

    /**
     * @param array<string,string|int> $context
     * @throws FindingAuditException
     */
    private function dispatch(string $type, array $context): void
    {
        try {
            $event = SecurityEvent::create(
                new SecurityEventType($type),
                Severity::low(),
                self::SOURCE,
                $context
            );

            $this->dispatcher->dispatch($event);
        } catch (\Throwable $e) {
            throw new FindingAuditException('Finding audit event could not be dispatched.');
        }
    }
}
