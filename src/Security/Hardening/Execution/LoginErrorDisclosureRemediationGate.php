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
 * Login error disclosure submission gate (M4.15 third
 * automatic control).
 *
 * The authoritative execution/eligibility layer for the
 * login_error_disclosure control, following the Application
 * Password gate pattern without sharing any of its state:
 * every submission passes fresh multisite, conflict, and
 * fingerprint checks here before the shared executor may
 * capture state, open a journal, or mutate anything. Any gate
 * refusal means no mutation, no journal write, and no audit
 * event at all.
 *
 * Order: capability → dedicated nonce → control allowlist →
 * multisite block → fresh assessment → fresh plan → replay
 * delegation when already generic → stored-policy conflict
 * block → extended fingerprint match → shared executor.
 */
final class LoginErrorDisclosureRemediationGate
{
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
     * @var callable Receives nothing, returns the raw stored policy value.
     */
    private $stored_policy_reader;

    /**
     * @var callable Receives nothing, returns bool multisite state.
     */
    private $is_multisite_fn;

    /**
     * @param callable $stored_policy_reader (): mixed raw stored policy value.
     * @param callable $is_multisite_fn      (): bool.
     */
    public function __construct(
        Authorization $authorization,
        HardeningAssessmentService $assessments,
        HardeningRemediationPlanningService $planning,
        HardeningRemediationExecutor $executor,
        callable $stored_policy_reader,
        callable $is_multisite_fn
    ) {
        $this->authorization        = $authorization;
        $this->assessments          = $assessments;
        $this->planning             = $planning;
        $this->executor             = $executor;
        $this->stored_policy_reader = $stored_policy_reader;
        $this->is_multisite_fn      = $is_multisite_fn;
    }

    /**
     * Handle one raw request-like payload for the
     * login_error_disclosure control. Never throws: unexpected
     * trouble degrades to a bounded indeterminate refusal.
     *
     * @param array<mixed> $request Untrusted control/nonce/fingerprint values.
     * @param callable $nonce_verifier Receives (string $nonce, string $action), returns bool.
     */
    public function handle(array $request, callable $nonce_verifier): HardeningExecutionControllerOutcome
    {
        try {
            return $this->handle_inner($request, $nonce_verifier);
        } catch (\Throwable $e) {
            return HardeningExecutionControllerOutcome::create(
                HardeningExecutionControllerOutcome::EXECUTED,
                HardeningExecutionResult::create(
                    LoginErrorDisclosureHardeningAdapter::CONTROL_ID,
                    HardeningExecutionStatus::indeterminate(),
                    'Execution could not be completed safely.',
                    'none',
                    'unknown'
                ),
                'Execution request completed.'
            );
        }
    }

    /**
     * @param array<mixed> $request
     */
    private function handle_inner(array $request, callable $nonce_verifier): HardeningExecutionControllerOutcome
    {
        $control_id = LoginErrorDisclosureHardeningAdapter::CONTROL_ID;

        if (!$this->authorization->can_manage()) {
            return HardeningExecutionControllerOutcome::create(
                HardeningExecutionControllerOutcome::DENIED_UNAUTHORIZED,
                null,
                'You are not allowed to manage hardening.'
            );
        }

        $nonce = RequestSanitization::text(
            isset($request[HardeningExecutionController::NONCE_FIELD]) ? $request[HardeningExecutionController::NONCE_FIELD] : null
        );

        if ($nonce === null) {
            return $this->denied_invalid_nonce();
        }

        try {
            $verified = (bool) call_user_func($nonce_verifier, $nonce, HardeningExecutionController::PILOT_NONCE_ACTION);
        } catch (\Throwable $e) {
            return $this->denied_invalid_nonce();
        }

        if (!$verified) {
            return $this->denied_invalid_nonce();
        }

        $submitted_control = RequestSanitization::text(
            isset($request[HardeningExecutionController::CONTROL_FIELD]) ? $request[HardeningExecutionController::CONTROL_FIELD] : null,
            64
        );

        if ($submitted_control === null) {
            return $this->rejected_unknown_control();
        }

        try {
            HardeningControlRegistry::assert_valid_id($submitted_control);
        } catch (\Throwable $e) {
            return $this->rejected_unknown_control();
        }

        if ($submitted_control !== $control_id) {
            return $this->rejected_unknown_control();
        }

        if ($this->is_multisite()) {
            return $this->executed_refusal(
                $control_id,
                HardeningExecutionStatus::blocked(),
                'Automatic generic login message remediation is not available on multisite.',
                $this->desired_fallback($control_id)
            );
        }

        try {
            $assessment = $this->assessments->assess($control_id);
        } catch (\Throwable $e) {
            $assessment = null;
        }

        if ($assessment === null) {
            return $this->executed_refusal(
                $control_id,
                HardeningExecutionStatus::indeterminate(),
                'The current state could not be established safely.',
                $this->desired_fallback($control_id)
            );
        }

        try {
            $plan = $this->planning->plan($assessment);
        } catch (\Throwable $e) {
            return $this->executed_refusal(
                $control_id,
                HardeningExecutionStatus::indeterminate(),
                'A fresh remediation plan could not be completed safely.',
                $assessment->desired_state()
            );
        }

        if ($assessment->status()->value() === HardeningStatus::COMPLIANT) {
            // Replay or natively generic: delegate so the
            // shared executor reports not-required with zero
            // mutation and zero journal writes.
            return $this->delegate($control_id, $assessment, $plan);
        }

        $stored_enabled = $this->stored_policy_is_enabled();

        if ($stored_enabled) {
            // Stored intent without effective state: another
            // plugin or configuration is overriding the fixed
            // callback. Suppress the normal Apply path.
            return $this->executed_refusal(
                $control_id,
                HardeningExecutionStatus::blocked(),
                'The stored policy is enabled but WordPress is still showing specific login error messages. Another plugin or configuration may be overriding this setting.',
                $assessment->desired_state()
            );
        }

        $submitted_fingerprint = RequestSanitization::text(
            isset($request[HardeningExecutionController::FINGERPRINT_FIELD])
                ? $request[HardeningExecutionController::FINGERPRINT_FIELD]
                : null,
            128
        );

        if (!LoginErrorDisclosureExecutionFingerprint::matches(
            $assessment,
            $plan,
            $stored_enabled,
            $submitted_fingerprint
        )) {
            return HardeningExecutionControllerOutcome::create(
                HardeningExecutionControllerOutcome::DENIED_STALE,
                null,
                'The hardening state changed before this request was applied.'
            );
        }

        return $this->delegate($control_id, $assessment, $plan);
    }

    /**
     * @throws \InvalidArgumentException When the assessment and plan disagree on the control.
     */
    private function delegate(string $control_id, \Kumaro\Shield\Security\Hardening\HardeningAssessment $assessment, \Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationPlan $plan): HardeningExecutionControllerOutcome
    {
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

    private function stored_policy_is_enabled(): bool
    {
        try {
            $stored = call_user_func($this->stored_policy_reader);
        } catch (\Throwable $e) {
            return false;
        }

        return LoginErrorDisclosureHardeningAdapter::is_policy_enabled($stored);
    }

    private function is_multisite(): bool
    {
        try {
            return (bool) call_user_func($this->is_multisite_fn);
        } catch (\Throwable $e) {
            return false;
        }
    }

    private function desired_fallback(string $control_id): string
    {
        try {
            $assessment = $this->assessments->assess($control_id);

            if ($assessment !== null) {
                return $assessment->desired_state();
            }
        } catch (\Throwable $e) {
            // Fall through to the sentinel below.
        }

        return 'unknown';
    }

    private function executed_refusal(
        string $control_id,
        HardeningExecutionStatus $status,
        string $explanation,
        string $desired
    ): HardeningExecutionControllerOutcome {
        return HardeningExecutionControllerOutcome::create(
            HardeningExecutionControllerOutcome::EXECUTED,
            HardeningExecutionResult::create(
                $control_id,
                $status,
                $explanation,
                'none',
                $desired
            ),
            'Execution request completed.'
        );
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
