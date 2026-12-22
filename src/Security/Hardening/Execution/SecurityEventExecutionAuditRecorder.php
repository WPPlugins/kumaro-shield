<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

use Kumaro\Shield\Security\Event\SecurityEvent;
use Kumaro\Shield\Security\Event\SecurityEventDispatcher;
use Kumaro\Shield\Security\Event\SecurityEventType;
use Kumaro\Shield\Security\Event\Severity;

/**
 * M2-backed execution audit recorder (M4.3 safety).
 *
 * Translates bounded execution audits into the existing
 * security-event pipeline — no new tables, no new storage, no
 * generic logging framework. Context carries exactly four
 * scalar codes (control, result, previous state, desired
 * state); severity reflects outcome gravity as an initial
 * mapping (failures high, applied/rolled-back medium).
 * Dispatch failures propagate as typed audit exceptions so the
 * executor can mark results degraded.
 */
final class SecurityEventExecutionAuditRecorder implements HardeningExecutionAuditRecorder
{
    /**
     * Trusted event source for hardening execution audits.
     */
    public const SOURCE = 'hardening';

    /**
     * @var SecurityEventDispatcher
     */
    private $dispatcher;

    public function __construct(SecurityEventDispatcher $dispatcher)
    {
        $this->dispatcher = $dispatcher;
    }

    /**
     * @throws HardeningAuditException When the audit event cannot be dispatched.
     */
    public function record(HardeningExecutionAudit $audit): void
    {
        try {
            $event = SecurityEvent::create(
                new SecurityEventType($this->event_type_for($audit->result())),
                $this->severity_for($audit->result()),
                self::SOURCE,
                [
                    'control_id'     => $audit->control_id(),
                    'result'         => $audit->result(),
                    'previous_state' => $audit->previous_state_code(),
                    'desired_state'  => $audit->desired_state_code(),
                ]
            );

            $this->dispatcher->dispatch($event);
        } catch (HardeningAuditException $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new HardeningAuditException(
                'Hardening execution audit could not be recorded.'
            );
        }
    }

    /**
     * @throws HardeningAuditException When the result has no audit event type.
     */
    private function event_type_for(string $result): string
    {
        switch ($result) {
            case HardeningExecutionStatus::APPLIED:
                return HardeningExecutionEventTypes::REMEDIATION_APPLIED;
            case HardeningExecutionStatus::FAILED:
                return HardeningExecutionEventTypes::REMEDIATION_FAILED;
            case HardeningExecutionStatus::ROLLED_BACK:
                return HardeningExecutionEventTypes::REMEDIATION_ROLLED_BACK;
            case HardeningExecutionStatus::ROLLBACK_FAILED:
                return HardeningExecutionEventTypes::REMEDIATION_ROLLBACK_FAILED;
            default:
                throw new HardeningAuditException(
                    'Hardening execution audit records only mutation attempts.'
                );
        }
    }

    private function severity_for(string $result): Severity
    {
        if ($result === HardeningExecutionStatus::FAILED || $result === HardeningExecutionStatus::ROLLBACK_FAILED) {
            return Severity::high();
        }

        return Severity::medium();
    }
}
