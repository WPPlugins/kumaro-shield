<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

/**
 * Bounded administrator feedback vocabulary (M4.8 administration).
 *
 * Fixed human messages keyed by bounded notice codes produced
 * by the action handler. Unknown codes resolve to a generic
 * failure sentence so output stays safe even under misuse;
 * raw exception or controller messages never appear here.
 */
final class HardeningAdminNotices
{
    /**
     * @var array<string,string> Notice code to fixed message.
     */
    private const MESSAGES = [
        'review-recorded'            => 'Disposition recorded.',
        'review-already'             => 'That disposition was already recorded.',
        'review-stale'               => 'The hardening state changed. Review the updated analysis.',
        'review-invalid'             => 'That disposition is not available for the current analysis.',
        'review-conflict'            => 'A different disposition is already recorded for this attempt.',
        'review-unavailable'         => 'The review could not be completed. Review the current state and try again.',
        'manual-opened'              => 'Manual remediation tracking started.',
        'manual-already'             => 'Manual remediation tracking is already open for this decision.',
        'manual-ineligible'          => 'Only manual-remediation decisions can be tracked.',
        'manual-missing'             => 'The manual remediation record could not be found.',
        'manual-progress'            => 'Manual remediation marked in progress.',
        'manual-closed'              => 'Manual remediation case closed without compliance verification.',
        'manual-updated'             => 'The manual remediation case was updated.',
        'manual-verified'            => 'Current state verified as compliant.',
        'manual-still-non-compliant' => 'Current state is still non-compliant.',
        'manual-drift'               => 'The desired state changed since tracking opened. Nothing was marked resolved.',
        'manual-unverifiable'        => 'The current state could not be established safely. The case is unchanged.',
        'manual-stale'               => 'The manual remediation record changed before your submission. Refresh and review.',
        'manual-terminal'            => 'That manual remediation case is already closed to further transitions.',
        'action-denied'              => 'You are not allowed to perform that action.',
        'action-invalid'             => 'That submission could not be verified.',
        'action-failed'              => 'Unable to complete the operation.',
        'hardening-applied'          => 'Hardening change applied and verified.',
        'hardening-rolled-back'      => 'The hardening change could not be verified and was rolled back.',
        'hardening-rollback-failed'  => 'The hardening change could not be verified and rollback also failed. Review the current state immediately.',
        'hardening-stale'            => 'The hardening state changed before this request was applied. Review the current state and try again if necessary.',
        'hardening-journal-failed'   => 'The hardening change was not applied because the safety journal could not be created.',
        'hardening-not-required'     => 'The control already meets policy. No change was needed.',
        'hardening-failed'           => 'The hardening change could not be applied safely.',
        'hardening-blocked'          => 'Automatic execution is blocked for this control in its current state.',
        'hardening-unavailable'      => 'Hardening execution is temporarily unavailable.',
    ];

    public static function message(string $code): ?string
    {
        return isset(self::MESSAGES[$code]) ? self::MESSAGES[$code] : null;
    }

    public static function fallback(): string
    {
        return self::MESSAGES['action-failed'];
    }

    private function __construct()
    {
    }
}
