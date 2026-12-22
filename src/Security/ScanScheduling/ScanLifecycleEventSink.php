<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\ScanScheduling;

use Kumaro\Shield\Security\Event\InMemorySecurityEventDispatcher;
use Kumaro\Shield\Security\Event\SecurityEvent;
use Kumaro\Shield\Security\Event\SecurityEventType;
use Kumaro\Shield\Security\Event\Severity;
use Kumaro\Shield\Security\Scanner\Run\ScanId;
use Kumaro\Shield\Security\Scanner\Run\ScanRun;
use Kumaro\Shield\Security\Scanner\Run\ScanRunStatus;

/**
 * Dispatcher-backed scan lifecycle audit sink (WP1-A failure and
 * degraded-service reporting).
 *
 * Turns the continuation service's audit calls into durable
 * `scan.*` security events through the M2 pipeline, so scan
 * starts, completions, partial coverage, failures, and
 * cancellations appear in the security activity view. Each
 * event carries the run ID, the lifecycle reason, and the
 * run's current counters (when readable) — never file paths
 * or finding contents.
 *
 * Malformed calls throw (the audit recorder counts them as
 * dropped); an unreadable run degrades to an ID-and-reason
 * event rather than no event.
 */
final class ScanLifecycleEventSink
{
    public const SOURCE = 'scanner';

    public const MAX_REASON_LENGTH = 128;

    /**
     * @var InMemorySecurityEventDispatcher
     */
    private $dispatcher;

    /**
     * @var callable Reads authoritative run state: (string $run_id): ?ScanRun.
     */
    private $run_reader;

    public function __construct(InMemorySecurityEventDispatcher $dispatcher, callable $run_reader)
    {
        $this->dispatcher = $dispatcher;
        $this->run_reader = $run_reader;
    }

    /**
     * @throws \InvalidArgumentException On unknown events or bad reasons.
     * @throws \Kumaro\Shield\Security\Scanner\Run\ScanRunException On bad run IDs.
     */
    public function __invoke(string $event, string $run_id, string $reason): void
    {
        if (!ScanAuditEvents::is_valid($event)) {
            throw new \InvalidArgumentException('Unknown scan lifecycle event.');
        }

        ScanId::assert_valid($run_id);

        if ($reason === '' || strlen($reason) > self::MAX_REASON_LENGTH || strpos($reason, "\0") !== false) {
            throw new \InvalidArgumentException('Scan lifecycle reason must be bounded and NUL-free.');
        }

        $context = [
            'run_id' => $run_id,
            'reason' => $reason,
        ];

        try {
            $run = call_user_func($this->run_reader, $run_id);
        } catch (\Throwable $exception) {
            $run = null;
        }

        if ($run instanceof ScanRun) {
            $context['status']      = $run->status();
            $context['entries']     = $run->entries();
            $context['directories'] = $run->directories();
            $context['batch_count'] = $run->batch_count();

            if ($run->failure_code() !== null) {
                $context['failure_code'] = $run->failure_code();
            }

            if ($run->limit_reason() !== null) {
                $context['limit_reason'] = $run->limit_reason();
            }
        }

        $this->dispatcher->dispatch(
            SecurityEvent::create(
                new SecurityEventType($event),
                self::severity_for($event),
                self::SOURCE,
                $context
            )
        );
    }

    private static function severity_for(string $event): Severity
    {
        if ($event === ScanAuditEvents::SCAN_FAILED) {
            return Severity::high();
        }

        if ($event === ScanAuditEvents::SCAN_CONTINUATION_FAILED
            || $event === ScanAuditEvents::SCAN_PARTIAL
        ) {
            return Severity::medium();
        }

        if ($event === ScanAuditEvents::SCAN_CANCELLED) {
            return Severity::low();
        }

        return Severity::info();
    }
}
