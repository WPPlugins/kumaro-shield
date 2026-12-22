<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationPlan;

/**
 * Deterministic stale-state fingerprint (M4.9 pilot).
 *
 * Binds one rendered assessment-plus-plan pair to a short
 * opaque token the administrator's browser returns with the
 * explicit confirmation. At submission time the server
 * recomputes the fingerprint from a fresh assessment and a
 * fresh plan; any drift in current state, desired state, plan
 * status, capability, or action kind changes the token, and
 * the request is refused before any journal write or mutation.
 *
 * The token carries no authority by itself — capability and
 * nonce gates run first — and it encodes no values an
 * administrator could act on: it is only provenance that the
 * reviewed remediation condition still holds.
 */
final class HardeningExecutionFingerprint
{
    /**
     * Fingerprint version prefix: any future algorithm change
     * must bump this so old tokens never verify.
     */
    public const VERSION = 'kumaro-shield-pilot-v1';

    /**
     * Expected token length in characters (SHA-256 hex).
     */
    public const LENGTH = 64;

    /**
     * @throws \InvalidArgumentException When the assessment and plan disagree on the control.
     */
    public static function for_plan(HardeningAssessment $assessment, HardeningRemediationPlan $plan): string
    {
        $control_id = $assessment->control()->id();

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
        ];

        return hash('sha256', implode("\n", $parts));
    }

    /**
     * Whether a submitted token matches the fresh pair, using a
     * timing-safe comparison. Non-strings never match.
     *
     * @param mixed $submitted Untrusted browser-supplied token.
     */
    public static function matches(
        HardeningAssessment $assessment,
        HardeningRemediationPlan $plan,
        $submitted
    ): bool {
        if (!is_string($submitted) || $submitted === '') {
            return false;
        }

        try {
            $expected = self::for_plan($assessment, $plan);
        } catch (\Throwable $e) {
            return false;
        }

        return hash_equals($expected, $submitted);
    }

    private function __construct()
    {
    }
}
