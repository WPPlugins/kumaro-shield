<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

use Kumaro\Shield\Security\Hardening\Execution\HardeningExecutionController;

/**
 * Pilot execution form renderer (M4.9 pilot).
 *
 * Pure presentation for the single explicit administrator
 * action. Renders exactly one confirmation form for the pilot
 * control — never bulk actions, never a second control, never
 * executable content. The form returns only bounded
 * identifiers and provenance (control plus fingerprint); the
 * desired state always comes from server-side policy at
 * submission time. Without a usable nonce no form is emitted.
 */
final class HardeningPilotActionRenderer
{
    /**
     * Explicit per-control submit wording for the pilot.
     */
    public const SUBMIT_LABEL = 'Disable authenticated XML-RPC methods';

    /**
     * Concise scope limitation shown beside the action: the
     * limitation must be visible before execution, not only in
     * documentation.
     */
    public const SCOPE_NOTE = 'This disables XML-RPC methods that require authentication. Pingbacks and other unauthenticated/custom XML-RPC methods are not controlled by this setting.';

    /**
     * Bounded stored-policy conflict guidance: shown instead of
     * the action form when the stored policy is enabled but the
     * effective state does not match it. Keeps the narrow
     * authenticated-method semantics, names no plugin, and
     * dumps no hooks — the conflicting party is not reliably
     * known.
     */
    public const CONFLICT_NOTE = 'Kumaro Shield\'s policy is enabled, but the current WordPress authenticated XML-RPC method state does not match it. Another plugin or configuration may be overriding this setting.';

    /**
     * Render the pilot section, or an empty string when there is
     * no pilot action to offer.
     */
    public function render(?HardeningPilotAction $action, string $nonce): string
    {
        if ($action === null) {
            return '';
        }

        $html = '<h3>' . self::escape('Limited Pilot Hardening Action') . '</h3>';
        $html .= '<p>' . self::escape('One limited pilot control can be changed here, and only after explicit confirmation. Nothing runs automatically.') . '</p>';

        if ($nonce === '') {
            $html .= '<p>' . self::escape('The pilot action is temporarily unavailable.') . '</p>';

            return $html;
        }

        $html .= '<p>' . self::escape(
            'Impact: ' . self::word_label($action->impact())
            . ' — Reversibility: ' . self::phrase_label($action->reversibility())
            . ' — Kumaro Shield will verify the change after applying it.'
        ) . '</p>';
        $html .= '<p>' . self::escape(self::SCOPE_NOTE) . '</p>';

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

        $html = '<h3>' . self::escape('Limited Pilot Hardening Action') . '</h3>';
        $html .= '<p>' . self::escape(self::CONFLICT_NOTE) . '</p>';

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
