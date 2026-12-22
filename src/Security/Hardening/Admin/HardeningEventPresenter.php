<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

use Kumaro\Shield\Security\Event\SecurityEvent;
use Kumaro\Shield\Security\Hardening\Execution\HardeningExecutionEventTypes;
use Kumaro\Shield\Security\Hardening\ManualRemediation\HardeningManualRemediationEventTypes;
use Kumaro\Shield\Security\Hardening\Review\HardeningRecoveryReviewEventTypes;

/**
 * Privacy-safe presentation mapping for hardening events (M4.8).
 *
 * Pure mapping from durable SecurityEvent to display rows — no I/O,
 * no policy calculation, no user lookups, no external calls. Only
 * the nine hardening event types map to rows; anything else
 * (authentication events, unknown future types) maps to null so the
 * view skips it rather than dumping raw JSON. Context contributes
 * at most one allowlisted control identifier; usernames, addresses,
 * raw states, and unexpected keys are never surfaced. Returned
 * strings are raw values for the caller to escape in output
 * context.
 */
final class HardeningEventPresenter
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
     * Map one event to a display row, or null when the type is not a
     * supported hardening type (caller skips it).
     *
     * @return array{title:string,occurred_at:string,detail:string|null}|null
     */
    public function present(SecurityEvent $event): ?array
    {
        $title = self::title_for($event->type()->value());

        if ($title === null) {
            return null;
        }

        return [
            'title'       => $title,
            'occurred_at' => $this->format_time($event->occurred_at()),
            'detail'      => self::control_detail($event->context()),
        ];
    }

    /**
     * Fixed human title per hardening event type, or null for
     * anything outside the hardening family.
     */
    private static function title_for(string $type): ?string
    {
        switch ($type) {
            case HardeningExecutionEventTypes::REMEDIATION_APPLIED:
                return 'Hardening remediation applied';
            case HardeningExecutionEventTypes::REMEDIATION_FAILED:
                return 'Hardening remediation failed';
            case HardeningExecutionEventTypes::REMEDIATION_ROLLED_BACK:
                return 'Hardening remediation rolled back';
            case HardeningExecutionEventTypes::REMEDIATION_ROLLBACK_FAILED:
                return 'Hardening remediation rollback failed';
            case HardeningRecoveryReviewEventTypes::RECOVERY_REVIEW_RESOLVED:
                return 'Recovery review decision recorded';
            case HardeningManualRemediationEventTypes::REMEDIATION_OPENED:
                return 'Manual remediation tracking opened';
            case HardeningManualRemediationEventTypes::REMEDIATION_IN_PROGRESS:
                return 'Manual remediation marked in progress';
            case HardeningManualRemediationEventTypes::REMEDIATION_VERIFIED_RESOLVED:
                return 'Manual remediation verified resolved';
            case HardeningManualRemediationEventTypes::REMEDIATION_CLOSED_NO_CHANGE:
                return 'Manual remediation closed without change';
            default:
                return null;
        }
    }

    /**
     * At most one allowlisted control identifier from event
     * context; everything else is ignored.
     *
     * @param array<string,mixed> $context
     */
    private static function control_detail(array $context): ?string
    {
        if (!isset($context['control_id']) || !is_string($context['control_id'])) {
            return null;
        }

        $control_id = trim($context['control_id']);

        if ($control_id === '' || strlen($control_id) > 64) {
            return null;
        }

        if (preg_match('/^[a-z0-9_]{1,64}$/', $control_id) !== 1) {
            return null;
        }

        return sprintf('Control: %s', $control_id);
    }

    private function format_time(\DateTimeImmutable $at): string
    {
        $formatted = call_user_func($this->time_formatter, $at);

        return is_string($formatted) && $formatted !== '' ? $formatted : $at->format('Y-m-d H:i:s');
    }
}
