<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Activity;

use Kumaro\Shield\Security\AbuseRuntime\AbuseEventTypes;
use Kumaro\Shield\Security\Event\SecurityEvent;
use Kumaro\Shield\Security\Findings\FindingEventTypes;
use Kumaro\Shield\Security\Firewall\WafEventTypes;
use Kumaro\Shield\Security\ScanScheduling\ScanAuditEvents;

/**
 * Privacy-safe presentation mapping for security activity (WP1-B).
 *
 * Pure mapping from durable SecurityEvent to display rows — no
 * I/O, no policy calculation, no user lookups. Each supported
 * type declares an explicit context allowlist; anything else is
 * never surfaced. Unknown future types map to null so the view
 * skips them rather than dumping raw JSON. Returned strings
 * are raw values for the caller to escape.
 *
 * Monitor-only honesty (CTO-10): every request-monitoring and
 * abuse-detection row states that the request was observed,
 * not blocked. Nothing here may imply active enforcement.
 */
final class SecurityActivityPresenter
{
    /**
     * @var callable Formats an occurrence instant: (\DateTimeImmutable): string.
     */
    private $time_formatter;

    /**
     * @param callable|null $time_formatter Receives the UTC occurrence
     *     instant. Defaults to a deterministic UTC rendering (with the
     *     WordPress site-local renderer when available).
     */
    public function __construct(?callable $time_formatter = null)
    {
        $this->time_formatter = $time_formatter ?? static function (\DateTimeImmutable $at): string {
            if (function_exists('wp_date')) {
                $formatted = wp_date('Y-m-d H:i:s T', $at->getTimestamp());

                if (is_string($formatted) && $formatted !== '') {
                    return $formatted;
                }
            }

            return $at->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s') . ' UTC';
        };
    }

    /**
     * Map one event to a display row, or null when the type is not
     * a supported activity type (caller skips it).
     *
     * @return array{title:string,severity:string,occurred_at:string,source:string,detail:string|null}|null
     */
    public function present(SecurityEvent $event): ?array
    {
        $type    = $event->type()->value();
        $context = $event->context();

        if ($type === WafEventTypes::OBSERVED) {
            return $this->row(
                $event,
                'Suspicious request observed (not blocked)',
                $this->waf_observed_detail($context)
            );
        }

        if ($type === WafEventTypes::RUNTIME_FAILED) {
            return $this->row(
                $event,
                'Request monitoring briefly unavailable',
                $this->waf_failure_detail($context)
            );
        }

        if ($type === AbuseEventTypes::SIGNAL_OBSERVED || $type === AbuseEventTypes::THRESHOLD_OBSERVED) {
            return $this->row(
                $event,
                $type === AbuseEventTypes::THRESHOLD_OBSERVED
                    ? 'Abusive behavior pattern observed (not blocked)'
                    : 'Unusual request behavior observed (not blocked)',
                $this->abuse_detail($context)
            );
        }

        $scan_row = $this->present_scan($event, $type, $context);

        if ($scan_row !== null) {
            return $scan_row;
        }

        return $this->present_finding($event, $type, $context);
    }

    /**
     * @return array{title:string,severity:string,occurred_at:string,source:string,detail:string|null}
     */
    private function row(SecurityEvent $event, string $title, ?string $detail): array
    {
        return [
            'title'       => $title,
            'severity'    => $event->severity()->value(),
            'occurred_at' => $this->format_time($event->occurred_at()),
            'source'      => $event->source(),
            'detail'      => $detail,
        ];
    }

    /**
     * @param array<mixed> $context
     */
    private function waf_observed_detail(array $context): string
    {
        $parts = [];

        $count = isset($context['observation_count']) ? $context['observation_count'] : null;

        if (is_int($count) && $count > 0) {
            $parts[] = $count === 1 ? '1 suspicious pattern' : sprintf('%d suspicious patterns', $count);
        }

        $route = isset($context['route_class']) ? $context['route_class'] : null;

        if (is_string($route) && $route !== '') {
            $parts[] = sprintf('on %s requests', $route);
        }

        $complete = isset($context['inspection_complete']) ? $context['inspection_complete'] : null;

        if ($complete === false) {
            $parts[] = 'inspection incomplete';
        }

        if ($parts === []) {
            return 'Monitor-only: the request was recorded and allowed through.';
        }

        return 'Monitor-only: ' . implode(', ', $parts) . '; the request was recorded and allowed through.';
    }

    /**
     * @param array<mixed> $context
     */
    private function waf_failure_detail(array $context): string
    {
        $code = isset($context['failure_code']) ? $context['failure_code'] : null;

        if (is_string($code) && $code !== '') {
            return sprintf('Monitoring failed open (%s): requests were allowed through uninspected.', $code);
        }

        return 'Monitoring failed open: requests were allowed through uninspected.';
    }

    /**
     * @param array<mixed> $context
     */
    private function abuse_detail(array $context): string
    {
        $parts = [];

        $classification = isset($context['classification']) ? $context['classification'] : null;

        if (is_string($classification) && $classification !== '') {
            $parts[] = sprintf('behavior %s', $classification);
        }

        $band = isset($context['risk_band']) ? $context['risk_band'] : null;

        if (is_string($band) && $band !== '') {
            $parts[] = sprintf('risk %s', $band);
        }

        $signals = isset($context['signal_codes']) ? $context['signal_codes'] : null;

        if (is_array($signals) && count($signals) > 0) {
            $parts[] = count($signals) === 1 ? '1 detection signal' : sprintf('%d detection signals', count($signals));
        }

        $route = isset($context['route_family']) ? $context['route_family'] : null;

        if (is_string($route) && $route !== '') {
            $parts[] = sprintf('on %s requests', $route);
        }

        if ($parts === []) {
            return 'Monitor-only: the source was recorded and not blocked. No visitor identity is stored.';
        }

        return 'Monitor-only: ' . implode(', ', $parts) . '; the source was recorded and not blocked.';
    }

    /**
     * @param array<mixed> $context
     *
     * @return array{title:string,severity:string,occurred_at:string,source:string,detail:string|null}|null
     */
    private function present_scan(SecurityEvent $event, string $type, array $context): ?array
    {
        $titles = [
            ScanAuditEvents::SCAN_STARTED            => 'Scan started',
            ScanAuditEvents::SCAN_COMPLETED         => 'Scan completed',
            ScanAuditEvents::SCAN_PARTIAL           => 'Scan partially completed',
            ScanAuditEvents::SCAN_FAILED            => 'Scan failed',
            ScanAuditEvents::SCAN_CANCELLED         => 'Scan cancelled',
            ScanAuditEvents::SCAN_CONTINUATION_FAILED => 'Scan continuation delayed',
        ];

        if (!isset($titles[$type])) {
            return null;
        }

        return $this->row($event, $titles[$type], $this->scan_detail($context));
    }

    /**
     * @param array<mixed> $context
     */
    private function scan_detail(array $context): ?string
    {
        $parts = [];

        $entries = isset($context['entries']) ? $context['entries'] : null;
        $batches = isset($context['batch_count']) ? $context['batch_count'] : null;

        if (is_int($entries) && is_int($batches) && ($entries > 0 || $batches > 0)) {
            $parts[] = sprintf(
                '%s files in %s batches',
                number_format($entries),
                number_format($batches)
            );
        }

        $failure = isset($context['failure_code']) ? $context['failure_code'] : null;

        if (is_string($failure) && $failure !== '') {
            $parts[] = sprintf('technical detail: %s', $failure);
        }

        $limit = isset($context['limit_reason']) ? $context['limit_reason'] : null;

        if (is_string($limit) && $limit !== '') {
            $parts[] = sprintf('coverage note: %s', $limit);
        }

        if ($parts === []) {
            return null;
        }

        return implode('; ', $parts) . '.';
    }

    /**
     * @param array<mixed> $context
     *
     * @return array{title:string,severity:string,occurred_at:string,source:string,detail:string|null}|null
     */
    private function present_finding(SecurityEvent $event, string $type, array $context): ?array
    {
        if ($type === FindingEventTypes::FINDING_ACKNOWLEDGED) {
            return $this->row($event, 'Finding acknowledged by an administrator', null);
        }

        if ($type === FindingEventTypes::FINDING_REOPENED) {
            return $this->row($event, 'Finding seen again after review', null);
        }

        if ($type === FindingEventTypes::FINDING_RESOLVED) {
            $resolved = isset($context['resolved']) ? $context['resolved'] : null;
            $detail   = is_int($resolved) && $resolved > 0
                ? sprintf('%d findings no longer observed and resolved.', $resolved)
                : null;

            return $this->row($event, 'Findings resolved by completed scan', $detail);
        }

        return null;
    }

    private function format_time(\DateTimeImmutable $at): string
    {
        $formatted = call_user_func($this->time_formatter, $at);

        return is_string($formatted) && $formatted !== '' ? $formatted : $at->format('Y-m-d H:i:s');
    }
}
