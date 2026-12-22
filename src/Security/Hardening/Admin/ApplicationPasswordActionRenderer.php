<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

use Kumaro\Shield\Security\Hardening\Credentials\ApplicationPasswordCredentialState;
use Kumaro\Shield\Security\Hardening\Execution\ApplicationPasswordRemediationGate;
use Kumaro\Shield\Security\Hardening\Execution\HardeningExecutionController;

/**
 * Application Password execution form renderer (M4.12 second
 * automatic control).
 *
 * Pure presentation for the explicit administrator action. It
 * renders exactly one confirmation form for the
 * application_passwords control — never bulk actions, never a
 * second control, never executable content — with the
 * credential-aware confirmation the control requires: a plain
 * explicit Apply when no credentials are known, and a
 * stronger explicit confirmation when credentials are known
 * to exist. The form returns only bounded identifiers and
 * provenance (control, reviewed credential class, optional
 * confirmation, fingerprint); the desired state always comes
 * from server-side policy at submission time. Without a
 * usable nonce no form is emitted.
 */
final class ApplicationPasswordActionRenderer
{
    /**
     * Explicit submit wording: the exact control title.
     */
    public const SUBMIT_LABEL = 'Disable Application Password authentication';

    /**
     * Truthful control description shown beside the action.
     */
    public const DESCRIPTION = 'WordPress stops accepting Application Password credentials for REST and XML-RPC authentication. Existing credentials are preserved and can work again when Application Password authentication is re-enabled. Normal WordPress password login is unaffected.';

    /**
     * Compatibility warning shown beside every action: the
     * consequence must be visible before execution, not only
     * in documentation.
     */
    public const COMPATIBILITY_NOTE = 'Important: integrations that authenticate with an Application Password may stop working until Application Password authentication is re-enabled. Normal WordPress password login is unaffected.';

    /**
     * Stronger confirmation label required when credentials
     * are known to exist.
     */
    public const STRONG_CONFIRM_LABEL = 'I understand that integrations using Application Password credentials may stop authenticating.';

    /**
     * Bounded stored-policy conflict guidance: shown instead
     * of the action form when the stored policy is enabled but
     * the effective state does not match it. Names no plugin
     * and dumps no hooks — the conflicting party is not
     * reliably known.
     */
    public const CONFLICT_NOTE = 'Kumaro Shield\'s policy is enabled, but WordPress currently allows Application Password authentication. Another plugin or configuration may be overriding this setting.';

    /**
     * Blocked-state guidance for multisite installations.
     */
    public const BLOCKED_MULTISITE_NOTE = 'Automatic Application Password remediation is not available on multisite. Application Password credentials apply per user across the network, so a site-local automatic change cannot be applied safely.';

    /**
     * Blocked-state guidance when credential state is unknown.
     */
    public const BLOCKED_UNKNOWN_NOTE = 'Existing Application Password credentials could not be established safely, so no automatic change is offered. An unknown credential state is never treated as zero. Review credentials manually before proceeding.';

    /**
     * Render the credential-aware action section, or an empty
     * string when there is no action to offer.
     */
    public function render_action(?ApplicationPasswordAction $action, string $nonce): string
    {
        if ($action === null) {
            return '';
        }

        $html = '<h3>' . self::escape(self::SUBMIT_LABEL) . '</h3>';
        $html .= '<p>' . self::escape(self::DESCRIPTION) . '</p>';
        $html .= '<p>' . self::escape(self::COMPATIBILITY_NOTE) . '</p>';
        $html .= '<p>' . self::escape($this->credential_line($action)) . '</p>';

        if ($nonce === '') {
            $html .= '<p>' . self::escape('The Application Password action is temporarily unavailable.') . '</p>';

            return $html;
        }

        $html .= '<p>' . self::escape(
            'Impact: ' . self::word_label($action->impact())
            . ' — Reversibility: ' . self::phrase_label($action->reversibility())
            . ' — Kumaro Shield will verify the change after applying it.'
        ) . '</p>';

        $html .= '<form method="post" action="">';
        $html .= '<p>';
        $html .= '<input type="hidden" name="' . self::escape_attr(HardeningExecutionController::CONTROL_FIELD) . '" value="' . self::escape_attr($action->control_id()) . '" />';
        $html .= '<input type="hidden" name="' . self::escape_attr(ApplicationPasswordRemediationGate::CREDENTIAL_FIELD) . '" value="' . self::escape_attr($action->credential_classification()) . '" />';
        $html .= '<input type="hidden" name="' . self::escape_attr(HardeningExecutionController::FINGERPRINT_FIELD) . '" value="' . self::escape_attr($action->fingerprint()) . '" />';
        $html .= '<input type="hidden" name="' . self::escape_attr(HardeningExecutionController::NONCE_FIELD) . '" value="' . self::escape_attr($nonce) . '" />';

        if ($action->requires_strong_confirmation()) {
            $html .= '<label>';
            $html .= '<input type="checkbox" name="' . self::escape_attr(ApplicationPasswordRemediationGate::CONFIRM_FIELD) . '" value="' . self::escape_attr(ApplicationPasswordRemediationGate::CONFIRM_VALUE) . '" /> ';
            $html .= self::escape(self::STRONG_CONFIRM_LABEL);
            $html .= '</label>';
        }

        $html .= '<input type="submit" class="button button-secondary" value="' . self::escape_attr(self::SUBMIT_LABEL) . '" />';
        $html .= '</p>';
        $html .= '</form>';

        return $html;
    }

    /**
     * Render the stored-policy conflict box, or an empty string
     * when there is no conflict to report. Informational only:
     * no form, no nonce, no execution affordance of any kind.
     */
    public function render_conflict(?HardeningPilotConflict $conflict): string
    {
        if ($conflict === null) {
            return '';
        }

        $html = '<h3>' . self::escape(self::SUBMIT_LABEL) . '</h3>';
        $html .= '<p>' . self::escape(self::CONFLICT_NOTE) . '</p>';

        return $html;
    }

    /**
     * Render the blocked-state box, or an empty string when
     * there is nothing to report. Informational only: no form,
     * no nonce, no execution affordance of any kind.
     */
    public function render_blocked(?ApplicationPasswordBlocked $blocked): string
    {
        if ($blocked === null) {
            return '';
        }

        $html = '<h3>' . self::escape(self::SUBMIT_LABEL) . '</h3>';

        if ($blocked->is_multisite()) {
            $html .= '<p>' . self::escape(self::BLOCKED_MULTISITE_NOTE) . '</p>';
        } else {
            $html .= '<p>' . self::escape(self::BLOCKED_UNKNOWN_NOTE) . '</p>';
        }

        return $html;
    }

    private function credential_line(ApplicationPasswordAction $action): string
    {
        if ($action->credential_classification() === ApplicationPasswordCredentialState::ZERO_KNOWN) {
            return 'No existing Application Password credentials were found.';
        }

        if ($action->counts_displayable()) {
            $credentials = $action->credential_count();
            $users       = $action->user_count();

            return sprintf(
                '%d Application Password %s for %d %s.',
                $credentials,
                $credentials === 1 ? 'credential exists' : 'credentials exist',
                $users,
                $users === 1 ? 'user' : 'users'
            );
        }

        return 'One or more Application Password credentials exist.';
    }

    private static function word_label(string $value): string
    {
        return ucfirst($value);
    }

    private static function phrase_label(string $value): string
    {
        return ucfirst(str_replace('_', ' ', $value));
    }

    private static function escape(string $text): string
    {
        if (function_exists('esc_html')) {
            return esc_html($text);
        }

        return htmlspecialchars($text, ENT_QUOTES, 'UTF-8');
    }

    private static function escape_attr(string $text): string
    {
        if (function_exists('esc_attr')) {
            return esc_attr($text);
        }

        return htmlspecialchars($text, ENT_QUOTES, 'UTF-8');
    }
}
