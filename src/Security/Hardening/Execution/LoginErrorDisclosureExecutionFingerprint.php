<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationPlan;

/**
 * Stored-policy-aware stale-state fingerprint for the
 * login_error_disclosure control (M4.15 third automatic
 * control).
 *
 * Binds one reviewed assessment-plus-plan pair to a short
 * opaque token extended with the one eligibility fact the
 * base pilot fingerprint does not carry: whether the stored
 * Kumaro policy was enabled at review time. At submission the
 * server recomputes the token from fresh state; any drift —
 * effective state, plan identity, or stored policy — changes
 * the token and the request is refused before any journal
 * write or mutation.
 *
 * Only control-relevant state is fingerprinted, never
 * usernames, passwords, login input, errors, IPs, or foreign
 * callback identities. Multisite identity is enforced fresh
 * at submission instead of fingerprinted, because it is
 * environment identity rather than reviewed state.
 */
final class LoginErrorDisclosureExecutionFingerprint
{
    /**
     * Fingerprint version prefix: any future algorithm change
     * must bump this so old tokens never verify.
     */
    public const VERSION = 'kumaro-shield-login-errors-v1';

    /**
     * Expected token length in characters (SHA-256 hex).
     */
    public const LENGTH = 64;

    /**
     * @throws \InvalidArgumentException When the assessment and plan disagree, or inputs are malformed.
     */
    public static function for_action(
        HardeningAssessment $assessment,
        HardeningRemediationPlan $plan,
        bool $stored_policy_enabled
    ): string {
        $control_id = $assessment->control()->id();

        if ($control_id !== LoginErrorDisclosureHardeningAdapter::CONTROL_ID) {
            throw new \InvalidArgumentException(
                'Login error disclosure fingerprints exist only for the login_error_disclosure control.'
            );
        }

        if ($plan->control()->id() !== $control_id) {
            throw new \InvalidArgumentException(
                'Execution fingerprint requires one assessment and one plan for the same control.'
            );
        }

        $action = $plan->action();

        $parts = [
            self::VERSION,
            $control_id,
            $assessment->current_state(),
            $assessment->desired_state(),
            $plan->status()->value(),
            $plan->capability()->value(),
            $action !== null ? $action->action_type() : 'none',
            $stored_policy_enabled ? 'stored-enabled' : 'stored-disabled',
        ];

        return hash('sha256', implode("\n", $parts));
    }

    /**
     * Whether a submitted token matches the fresh inputs, using
     * a timing-safe comparison. Non-strings never match.
     *
     * @param mixed $submitted Untrusted browser-supplied token.
     */
    public static function matches(
        HardeningAssessment $assessment,
        HardeningRemediationPlan $plan,
        bool $stored_policy_enabled,
        $submitted
    ): bool {
        if (!is_string($submitted) || $submitted === '') {
            return false;
        }

        try {
            $expected = self::for_action($assessment, $plan, $stored_policy_enabled);
        } catch (\Throwable $e) {
            return false;
        }

        return hash_equals($expected, $submitted);
    }

    private function __construct()
    {
    }
}
