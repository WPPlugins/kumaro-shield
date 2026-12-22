<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

use Kumaro\Shield\Authorization\Authorization;
use Kumaro\Shield\Security\Hardening\Execution\ApplicationPasswordsHardeningAdapter;
use Kumaro\Shield\Security\Hardening\Execution\HardeningExecutionController;
use Kumaro\Shield\Security\Hardening\Execution\LoginErrorDisclosureHardeningAdapter;
use Kumaro\Shield\Security\Hardening\Execution\HardeningExecutionControllerOutcome;
use Kumaro\Shield\Security\Hardening\Execution\HardeningExecutionStatus;
use Kumaro\Shield\Security\Hardening\HardeningCatalog;
use Kumaro\Shield\Support\RequestSanitization;

/**
 * Hardening operations POST handler (M4.8 administration).
 *
 * Dispatches same-page automatic-execution submissions to the
 * pilot controller — no generic action router, no arbitrary
 * action strings. Anything else (including the
 * protection-settings form sharing this page and any
 * submission shape this handler does not define) is ignored
 * so unrelated submissions pass through untouched. Recovery
 * review and case tracking (F-27/F-28) are Pro workflows
 * served entirely by the separately distributed Pro add-on
 * on its own pages; this handler defines no Pro submission
 * contract and gates nothing by edition. Capability is
 * checked before any controller runs. Results map to
 * bounded notice codes; raw outcome or exception messages
 * never leave this layer.
 */
final class HardeningAdminActionHandler
{
    /**
     * @var Authorization
     */
    private $authorization;

    /**
     * @var callable|null Lazily composes the pilot execution
     *     controller; invoked only for pilot submissions, after
     *     capability checks. Receives nothing, returns the
     *     controller or null when execution is unavailable.
     */
    private $execution_factory;

    public function __construct(
        Authorization $authorization,
        ?callable $execution_factory = null
    ) {
        $this->authorization     = $authorization;
        $this->execution_factory = $execution_factory;
    }

    /**
     * Whether a POST-like payload carries a hardening
     * submission (as opposed to, say, the
     * protection-settings form on the same page).
     *
     * @param array<mixed> $post
     */
    public static function is_hardening_submission(array $post): bool
    {
        // Presence, not isset: intake extraction encodes a
        // present-but-invalid fingerprint as a null marker, which
        // must still route here and fail closed downstream.
        return array_key_exists(HardeningExecutionController::FINGERPRINT_FIELD, $post);
    }

    /**
     * Handle one hardening submission, or ignore non-hardening
     * payloads. Never throws: controller trouble degrades to a
     * bounded failure notice.
     *
     * @param array<mixed> $post Allowlist-extracted POST-like payload
     *     (see RequestSanitization::pick()); whole raw snapshots must
     *     not be passed.
     * @param callable $nonce_verifier Receives (string $nonce, string $action), returns bool.
     */
    public function handle(array $post, callable $nonce_verifier): HardeningAdminActionResult
    {
        if (!$this->authorization->can_manage()) {
            return HardeningAdminActionResult::done('action-denied', HardeningAdminActionResult::KIND_ERROR);
        }

        if (array_key_exists(HardeningExecutionController::FINGERPRINT_FIELD, $post)) {
            return $this->handle_pilot_execution($post, $nonce_verifier);
        }

        return HardeningAdminActionResult::ignored();
    }

    /**
     * Route the automatic execution submissions to the M4.3
     * controller. Exact three-control allowlist only: any other
     * control identifier is rejected without touching execution.
     * The factory receives the submitted control identifier so
     * it can return the matching controller; legacy no-argument
     * factories keep working because extra arguments are
     * ignored. Never throws: controller trouble degrades to a
     * bounded failure notice.
     *
     * @param array<mixed> $post
     */
    private function handle_pilot_execution(array $post, callable $nonce_verifier): HardeningAdminActionResult
    {
        $control_id = RequestSanitization::text(
            isset($post[HardeningExecutionController::CONTROL_FIELD])
                ? $post[HardeningExecutionController::CONTROL_FIELD]
                : null,
            64
        );

        if ($control_id !== HardeningCatalog::CONTROL_XMLRPC
            && $control_id !== ApplicationPasswordsHardeningAdapter::CONTROL_ID
            && $control_id !== LoginErrorDisclosureHardeningAdapter::CONTROL_ID
        ) {
            return HardeningAdminActionResult::done('action-invalid', HardeningAdminActionResult::KIND_ERROR);
        }

        $factory = $this->execution_factory;

        if ($factory === null) {
            return HardeningAdminActionResult::done('hardening-unavailable', HardeningAdminActionResult::KIND_ERROR);
        }

        try {
            $controller = call_user_func($factory, $control_id);
        } catch (\Throwable $e) {
            return HardeningAdminActionResult::done('hardening-unavailable', HardeningAdminActionResult::KIND_ERROR);
        }

        if (!$controller instanceof HardeningExecutionController) {
            return HardeningAdminActionResult::done('hardening-unavailable', HardeningAdminActionResult::KIND_ERROR);
        }

        try {
            if ($control_id === ApplicationPasswordsHardeningAdapter::CONTROL_ID) {
                $outcome = $controller->handle_application_password_remediation($post, $nonce_verifier);
            } elseif ($control_id === LoginErrorDisclosureHardeningAdapter::CONTROL_ID) {
                $outcome = $controller->handle_login_error_disclosure_remediation($post, $nonce_verifier);
            } else {
                $outcome = $controller->handle_pilot_remediation($post, $nonce_verifier);
            }
        } catch (\Throwable $e) {
            return HardeningAdminActionResult::done('action-failed', HardeningAdminActionResult::KIND_ERROR);
        }

        return $this->map_pilot_outcome($outcome);
    }

    private function map_pilot_outcome(HardeningExecutionControllerOutcome $outcome): HardeningAdminActionResult
    {
        $status = $outcome->status();

        if ($status === HardeningExecutionControllerOutcome::DENIED_UNAUTHORIZED) {
            return HardeningAdminActionResult::done('action-denied', HardeningAdminActionResult::KIND_ERROR);
        }

        if ($status === HardeningExecutionControllerOutcome::DENIED_STALE) {
            return HardeningAdminActionResult::done('hardening-stale', HardeningAdminActionResult::KIND_ERROR);
        }

        if ($status !== HardeningExecutionControllerOutcome::EXECUTED || $outcome->result() === null) {
            return HardeningAdminActionResult::done('action-invalid', HardeningAdminActionResult::KIND_ERROR);
        }

        return $this->map_pilot_result($outcome->result()->status()->value(), $outcome->result()->is_journal_recorded());
    }

    private function map_pilot_result(string $execution_status, bool $journal_recorded): HardeningAdminActionResult
    {
        switch ($execution_status) {
            case HardeningExecutionStatus::APPLIED:
                return HardeningAdminActionResult::done('hardening-applied', HardeningAdminActionResult::KIND_SUCCESS);
            case HardeningExecutionStatus::ROLLED_BACK:
                return HardeningAdminActionResult::done('hardening-rolled-back', HardeningAdminActionResult::KIND_ERROR);
            case HardeningExecutionStatus::ROLLBACK_FAILED:
                return HardeningAdminActionResult::done('hardening-rollback-failed', HardeningAdminActionResult::KIND_ERROR);
            case HardeningExecutionStatus::NOT_REQUIRED:
                return HardeningAdminActionResult::done('hardening-not-required', HardeningAdminActionResult::KIND_INFO);
            case HardeningExecutionStatus::STALE:
                return HardeningAdminActionResult::done('hardening-stale', HardeningAdminActionResult::KIND_ERROR);
            case HardeningExecutionStatus::FAILED:
                return HardeningAdminActionResult::done('hardening-failed', HardeningAdminActionResult::KIND_ERROR);
            case HardeningExecutionStatus::BLOCKED:
                return HardeningAdminActionResult::done('hardening-blocked', HardeningAdminActionResult::KIND_ERROR);
            default:
                break;
        }

        // Guarded refusals stay truthful: a missing safety journal
        // names the journal, anything else stays generic.
        if ($execution_status === HardeningExecutionStatus::INDETERMINATE && !$journal_recorded) {
            return HardeningAdminActionResult::done('hardening-journal-failed', HardeningAdminActionResult::KIND_ERROR);
        }

        return HardeningAdminActionResult::done('hardening-unavailable', HardeningAdminActionResult::KIND_ERROR);
    }
}
