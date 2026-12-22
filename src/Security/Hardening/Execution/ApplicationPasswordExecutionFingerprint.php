<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

use Kumaro\Shield\Security\Hardening\Credentials\ApplicationPasswordCredentialState;
use Kumaro\Shield\Security\Hardening\HardeningAssessment;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationPlan;

/**
 * Credential-aware stale-state fingerprint for the
 * application_passwords control (M4.12 second automatic
 * control).
 *
 * Binds one reviewed assessment-plus-plan pair to a short
 * opaque token extended with the two eligibility facts the
 * base pilot fingerprint does not carry: the credential
 * existence classification the administrator reviewed, and
 * whether the stored Kumaro policy was enabled at review
 * time. At submission the server recomputes the token from
 * fresh state; any drift — effective state, plan identity,
 * stored policy, or credential classification — changes the
 * token and the request is refused before any journal write
 * or mutation.
 *
 * Only classifications are fingerprinted, never credential
 * counts, names, hashes, or secrets: a count moving within
 * ONE_OR_MORE keeps the stronger confirmation contract
 * intact, while every classification transition (including
 * any move to or from UNKNOWN) invalidates the token.
 * Multisite identity is enforced fresh at submission instead
 * of fingerprinted, because it is environment identity rather
 * than reviewed state.
 */
final class ApplicationPasswordExecutionFingerprint
{
    /**
     * Fingerprint version prefix: any future algorithm change
     * must bump this so old tokens never verify.
     */
    public const VERSION = 'kumaro-shield-app-passwords-v1';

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
        string $credential_classification,
        bool $stored_policy_enabled
    ): string {
        $control_id = $assessment->control()->id();

        if ($control_id !== ApplicationPasswordsHardeningAdapter::CONTROL_ID) {
            throw new \InvalidArgumentException(
                'Application Password fingerprints exist only for the application_passwords control.'
            );
        }

        if ($plan->control()->id() !== $control_id) {
            throw new \InvalidArgumentException(
                'Execution fingerprint requires one assessment and one plan for the same control.'
            );
        }

        if ($credential_classification !== ApplicationPasswordCredentialState::ZERO_KNOWN
            && $credential_classification !== ApplicationPasswordCredentialState::ONE_OR_MORE
        ) {
            throw new \InvalidArgumentException(
                'Application Password fingerprints require a known credential classification.'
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
            $credential_classification,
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
        string $credential_classification,
        bool $stored_policy_enabled,
        $submitted
    ): bool {
        if (!is_string($submitted) || $submitted === '') {
            return false;
        }

        try {
            $expected = self::for_action($assessment, $plan, $credential_classification, $stored_policy_enabled);
        } catch (\Throwable $e) {
            return false;
        }

        return hash_equals($expected, $submitted);
    }

    private function __construct()
    {
    }
}
