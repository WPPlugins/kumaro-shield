<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

use Kumaro\Shield\Security\Hardening\Execution\HardeningExecutionController;

/**
 * Login error disclosure execution form renderer (M4.15 third
 * automatic control).
 *
 * Pure presentation for the explicit administrator action. It
 * renders exactly one confirmation form for the
 * login_error_disclosure control — never bulk actions, never
 * a second control, never executable content. The form
 * returns only bounded identifiers and provenance (control
 * plus fingerprint); the desired state always comes from
 * server-side policy at submission time. Without a usable
 * nonce no form is emitted.
 */
final class LoginErrorDisclosureActionRenderer
{
    /**
     * Explicit submit wording: the exact control title.
     */
    public const SUBMIT_LABEL = 'Generic login failure messages';

    /**
     * Truthful control description shown beside the action.
     */
    public const DESCRIPTION = 'WordPress shows the same generic message for unknown usernames and incorrect passwords on the standard login form. Successful logins are unaffected.';

    /**
     * Compatibility warning shown beside every action: custom
     * login systems stay outside this control.
     */
    public const COMPATIBILITY_NOTE = 'Custom login pages or plugins may replace the standard login error message. Password-reset and other user-existence surfaces are not changed by this setting.';

    /**
     * Bounded stored-policy conflict guidance: shown instead
     * of the action form when the stored policy is enabled but
     * the effective state does not match it. Names no plugin
     * and dumps no hooks — the conflicting party is not
     * reliably known.
     */
    public const CONFLICT_NOTE = 'Kumaro Shield\'s generic login-message policy is enabled, but WordPress is currently showing specific login error messages. Another plugin or configuration may be overriding this setting.';

    /**
     * Blocked-state guidance for multisite installations.
     */
    public const BLOCKED_MULTISITE_NOTE = 'Automatic generic login message remediation is not available on multisite. The standard login form serves the whole network, so a site-local automatic change cannot be applied safely.';

    /**
     * Render the action section, or an empty string when there
     * is no action to offer.
     */
    public function render_action(?LoginErrorDisclosureAction $action, string $nonce): string
    {
        if ($action === null) {
            return '';
        }

        $html = '<h3>' . self::escape(self::SUBMIT_LABEL) . '</h3>';
        $html .= '<p>' . self::escape(self::DESCRIPTION) . '</p>';
        $html .= '<p>' . self::escape(self::COMPATIBILITY_NOTE) . '</p>';

        if ($nonce === '') {
            $html .= '<p>' . self::escape('The generic login message action is temporarily unavailable.') . '</p>';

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
        $html .= '<input type="hidden" name="' . self::escape_attr(HardeningExecutionController::FINGERPRINT_FIELD) . '" value="' . self::escape_attr($action->fingerprint()) . '" />';
        $html .= '<input type="hidden" name="' . self::escape_attr(HardeningExecutionController::NONCE_FIELD) . '" value="' . self::escape_attr($nonce) . '" />';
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
    public function render_blocked(?LoginErrorDisclosureBlocked $blocked): string
    {
        if ($blocked === null) {
            return '';
        }

        $html = '<h3>' . self::escape(self::SUBMIT_LABEL) . '</h3>';
        $html .= '<p>' . self::escape(self::BLOCKED_MULTISITE_NOTE) . '</p>';

        return $html;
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
