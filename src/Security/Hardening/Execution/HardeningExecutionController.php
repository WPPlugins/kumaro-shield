<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

use Kumaro\Shield\Authorization\Authorization;
use Kumaro\Shield\Security\Hardening\HardeningAssessmentService;
use Kumaro\Shield\Security\Hardening\HardeningControlRegistry;
use Kumaro\Shield\Security\Hardening\HardeningStatus;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationPlanningService;
use Kumaro\Shield\Support\RequestSanitization;

/**
 * Execution request boundary (M4.3 safety).
 *
 * The only path from a browser submission toward the executor:
 * capability first, then nonce, then control allowlisting —
 * with no side effects before all three pass. The desired
 * state always comes from server-side policy via fresh
 * assessment and planning; request values contribute only the
 * control identifier (from the registered set) and the nonce.
 * Nothing here registers hooks or renders buttons. The M4.9
 * pilot path adds a dedicated nonce plus a stale-state
 * fingerprint gate before delegating to the same executor.
 */
final class HardeningExecutionController
{
    /**
     * Narrow nonce action for execution requests.
     */
    public const NONCE_ACTION = 'kumaro_shield_execute_hardening';

    /**
     * Narrow nonce action for pilot execution requests. Dedicated
     * to the M4.9 pilot path: never shared with review, tracking,
     * or settings forms.
     */
    public const PILOT_NONCE_ACTION = 'kumaro_shield_execute_hardening_remediation';

    /**
     * Request fields. Only the control identifier and the nonce
     * are ever read; option names, paths, values, and callbacks
     * cannot be submitted because no code reads them.
     */
    public const NONCE_FIELD   = 'kumaro_shield_execution_nonce';
    public const CONTROL_FIELD = 'kumaro_shield_control';

    /**
     * Stale-state provenance field: the opaque fingerprint of the
     * assessment-plus-plan pair the administrator reviewed. Only
     * this token travels from the browser; the desired state,
     * eligibility, and rollback values always come from fresh
     * server-side state.
     */
    public const FINGERPRINT_FIELD = 'kumaro_shield_expected_fingerprint';

    /**
     * @var Authorization
     */
    private $authorization;

    /**
     * @var HardeningAssessmentService
     */
    private $assessments;

    /**
     * @var HardeningRemediationPlanningService
     */
    private $planning;

    /**
     * @var HardeningRemediationExecutor
     */
    private $executor;

    /**
     * @var ApplicationPasswordRemediationGate|null Credential-aware
     *     gate for the application_passwords control; null fails
     *     that path closed without touching execution.
     */
    private $application_passwords_gate;

    /**
     * @var LoginErrorDisclosureRemediationGate|null Multisite-aware
     *     gate for the login_error_disclosure control; null fails
     *     that path closed without touching execution.
     */
    private $login_error_disclosure_gate;

    public function __construct(
        Authorization $authorization,
        HardeningAssessmentService $assessments,
        HardeningRemediationPlanningService $planning,
        HardeningRemediationExecutor $executor,
        ?ApplicationPasswordRemediationGate $application_passwords_gate = null,
        ?LoginErrorDisclosureRemediationGate $login_error_disclosure_gate = null
    ) {
        $this->authorization              = $authorization;
        $this->assessments                = $assessments;
        $this->planning                   = $planning;
        $this->executor                   = $executor;
        $this->application_passwords_gate = $application_passwords_gate;
        $this->login_error_disclosure_gate = $login_error_disclosure_gate;
    }

    /**
     * Handle one raw request-like payload.
     *
     * Order: capability → nonce → control allowlist → fresh
     * server-side request → executor. Any failure before the
     * executor means no mutation, no audit event, and no
     * side effects at all.
     *
     * @param array<mixed> $request Untrusted control/nonce values.
     * @param callable $nonce_verifier Receives (string $nonce, string $action), returns bool.
     */
    public function handle(array $request, callable $nonce_verifier): HardeningExecutionControllerOutcome
    {
        if (!$this->authorization->can_manage()) {
            return HardeningExecutionControllerOutcome::create(
                HardeningExecutionControllerOutcome::DENIED_UNAUTHORIZED,
                null,
                'You are not allowed to manage hardening.'
            );
        }

        $nonce = RequestSanitization::text(
            isset($request[self::NONCE_FIELD]) ? $request[self::NONCE_FIELD] : null
        );

        if ($nonce === null) {
            return $this->denied_invalid_nonce();
        }

        try {
            $verified = (bool) call_user_func($nonce_verifier, $nonce, self::NONCE_ACTION);
        } catch (\Throwable $e) {
            return $this->denied_invalid_nonce();
        }

        if (!$verified) {
            return $this->denied_invalid_nonce();
        }

        $control_id = RequestSanitization::text(
            isset($request[self::CONTROL_FIELD]) ? $request[self::CONTROL_FIELD] : null,
            64
        );

        if ($control_id === null) {
            return $this->rejected_unknown_control();
        }

        try {
            HardeningControlRegistry::assert_valid_id($control_id);

            $assessment = $this->assessments->assess($control_id);
        } catch (\Throwable $e) {
            return $this->rejected_unknown_control();
        }

        if ($assessment === null) {
            return $this->rejected_unknown_control();
        }

        try {
            $execution_request = HardeningExecutionRequest::create(
                $control_id,
                $assessment,
                $this->planning->plan($assessment)
            );

            $result = $this->executor->execute($execution_request);
        } catch (\Throwable $e) {
            $result = HardeningExecutionResult::create(
                $control_id,
                HardeningExecutionStatus::indeterminate(),
                'Execution could not be completed safely.',
                'none',
                $assessment->desired_state()
            );
        }

        return HardeningExecutionControllerOutcome::create(
            HardeningExecutionControllerOutcome::EXECUTED,
            $result,
            'Execution request completed.'
        );
    }

    /**
     * Handle one pilot remediation submission (M4.9 pilot).
     *
     * Order: capability → dedicated nonce → control allowlist →
     * fresh assessment → fresh plan → stale-fingerprint match →
     * executor. A fresh compliant state skips the fingerprint gate
     * and delegates straight to the executor, so a repeated
     * submission after success reports not-required with zero
     * mutation. Any other moved state fails the gate. Any gate
     * failure before the executor means no mutation, no journal
     * write, and no audit event at all.
     *
     * @param array<mixed> $request Untrusted control/nonce/fingerprint values.
     * @param callable $nonce_verifier Receives (string $nonce, string $action), returns bool.
     */
    public function handle_pilot_remediation(array $request, callable $nonce_verifier): HardeningExecutionControllerOutcome
    {
        if (!$this->authorization->can_manage()) {
            return HardeningExecutionControllerOutcome::create(
                HardeningExecutionControllerOutcome::DENIED_UNAUTHORIZED,
                null,
                'You are not allowed to manage hardening.'
            );
        }

        $nonce = RequestSanitization::text(
            isset($request[self::NONCE_FIELD]) ? $request[self::NONCE_FIELD] : null
        );

        if ($nonce === null) {
            return $this->denied_invalid_nonce();
        }

        try {
            $verified = (bool) call_user_func($nonce_verifier, $nonce, self::PILOT_NONCE_ACTION);
        } catch (\Throwable $e) {
            return $this->denied_invalid_nonce();
        }

        if (!$verified) {
            return $this->denied_invalid_nonce();
        }

        $control_id = RequestSanitization::text(
            isset($request[self::CONTROL_FIELD]) ? $request[self::CONTROL_FIELD] : null,
            64
        );

        if ($control_id === null) {
            return $this->rejected_unknown_control();
        }

        try {
            HardeningControlRegistry::assert_valid_id($control_id);

            $assessment = $this->assessments->assess($control_id);
        } catch (\Throwable $e) {
            return $this->rejected_unknown_control();
        }

        if ($assessment === null) {
            return $this->rejected_unknown_control();
        }

        try {
            $plan = $this->planning->plan($assessment);
        } catch (\Throwable $e) {
            return HardeningExecutionControllerOutcome::create(
                HardeningExecutionControllerOutcome::EXECUTED,
                HardeningExecutionResult::create(
                    $control_id,
                    HardeningExecutionStatus::indeterminate(),
                    'A fresh remediation plan could not be completed safely.',
                    'none',
                    $assessment->desired_state()
                ),
                'Execution request completed.'
            );
        }

        if ($assessment->status()->value() !== HardeningStatus::COMPLIANT
            && !HardeningExecutionFingerprint::matches(
                $assessment,
                $plan,
                RequestSanitization::text(
                    isset($request[self::FINGERPRINT_FIELD]) ? $request[self::FINGERPRINT_FIELD] : null,
                    128
                )
            )
        ) {
            return HardeningExecutionControllerOutcome::create(
                HardeningExecutionControllerOutcome::DENIED_STALE,
                null,
                'The hardening state changed before this request was applied.'
            );
        }

        try {
            $result = $this->executor->execute(
                HardeningExecutionRequest::create($control_id, $assessment, $plan)
            );
        } catch (\Throwable $e) {
            $result = HardeningExecutionResult::create(
                $control_id,
                HardeningExecutionStatus::indeterminate(),
                'Execution could not be completed safely.',
                'none',
                $assessment->desired_state()
            );
        }

        return HardeningExecutionControllerOutcome::create(
            HardeningExecutionControllerOutcome::EXECUTED,
            $result,
            'Execution request completed.'
        );
    }

    /**
     * Handle one application_passwords remediation submission
     * (M4.12 second automatic control).
     *
     * Delegates to the credential-aware gate, which enforces
     * the multisite hard block, the stored-policy conflict
     * block, fresh credential eligibility, the stronger
     * confirmation contract, and the extended fingerprint
     * before the shared executor may act. Without a wired gate
     * the path fails closed to a bounded indeterminate refusal.
     *
     * @param array<mixed> $request Untrusted control/nonce/fingerprint/credential values.
     * @param callable $nonce_verifier Receives (string $nonce, string $action), returns bool.
     */
    public function handle_application_password_remediation(array $request, callable $nonce_verifier): HardeningExecutionControllerOutcome
    {
        if ($this->application_passwords_gate === null) {
            $control_id = ApplicationPasswordsHardeningAdapter::CONTROL_ID;

            try {
                $assessment = $this->assessments->assess($control_id);
                $desired    = $assessment !== null ? $assessment->desired_state() : 'unknown';
            } catch (\Throwable $e) {
                $desired = 'unknown';
            }

            return HardeningExecutionControllerOutcome::create(
                HardeningExecutionControllerOutcome::EXECUTED,
                HardeningExecutionResult::create(
                    $control_id,
                    HardeningExecutionStatus::indeterminate(),
                    'Execution could not be completed safely.',
                    'none',
                    $desired
                ),
                'Execution request completed.'
            );
        }

        return $this->application_passwords_gate->handle($request, $nonce_verifier);
    }

    /**
     * Handle one login_error_disclosure remediation submission
     * (M4.15 third automatic control).
     *
     * Delegates to the multisite-aware gate, which enforces
     * the multisite hard block, the stored-policy conflict
     * block, and the extended fingerprint before the shared
     * executor may act. Without a wired gate the path fails
     * closed to a bounded indeterminate refusal.
     *
     * @param array<mixed> $request Untrusted control/nonce/fingerprint values.
     * @param callable $nonce_verifier Receives (string $nonce, string $action), returns bool.
     */
    public function handle_login_error_disclosure_remediation(array $request, callable $nonce_verifier): HardeningExecutionControllerOutcome
    {
        if ($this->login_error_disclosure_gate === null) {
            $control_id = LoginErrorDisclosureHardeningAdapter::CONTROL_ID;

            try {
                $assessment = $this->assessments->assess($control_id);
                $desired    = $assessment !== null ? $assessment->desired_state() : 'unknown';
            } catch (\Throwable $e) {
                $desired = 'unknown';
            }

            return HardeningExecutionControllerOutcome::create(
                HardeningExecutionControllerOutcome::EXECUTED,
                HardeningExecutionResult::create(
                    $control_id,
                    HardeningExecutionStatus::indeterminate(),
                    'Execution could not be completed safely.',
                    'none',
                    $desired
                ),
                'Execution request completed.'
            );
        }

        return $this->login_error_disclosure_gate->handle($request, $nonce_verifier);
    }

    private function denied_invalid_nonce(): HardeningExecutionControllerOutcome
    {
        return HardeningExecutionControllerOutcome::create(
            HardeningExecutionControllerOutcome::DENIED_INVALID_NONCE,
            null,
            'Execution request could not be verified.'
        );
    }

    private function rejected_unknown_control(): HardeningExecutionControllerOutcome
    {
        return HardeningExecutionControllerOutcome::create(
            HardeningExecutionControllerOutcome::REJECTED_UNKNOWN_CONTROL,
            null,
            'Unknown hardening control.'
        );
    }
}
