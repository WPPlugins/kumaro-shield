<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Recovery\Admin;

use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryAnalysis;
use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryClassification;
use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryEligibility;

/**
 * Read-only recovery-analysis renderer (M4.5 reasoning).
 *
 * Pure presentation of typed recovery analyses: control,
 * conservative classification, current-state code, recovery
 * safety, and analysis instant — fully escaped. No
 * before-state values, no journal lifecycle writes, no forms,
 * no buttons, no links that change anything. Visibility is
 * gated by the caller-supplied management flag so unit tests
 * run without WordPress.
 */
final class HardeningRecoveryAnalysisRenderer
{
    /**
     * @param array<mixed> $analyses Typed recovery analyses; each one is validated.
     *
     * @throws \InvalidArgumentException When a non-analysis entry is given.
     */
    public function render_section(array $analyses, bool $can_manage): string
    {
        if (!$can_manage) {
            return '<p>' . self::escape('You are not allowed to manage these settings.') . '</p>';
        }

        foreach ($analyses as $analysis) {
            if (!$analysis instanceof HardeningRecoveryAnalysis) {
                throw new \InvalidArgumentException(
                    'Recovery analysis entries must be HardeningRecoveryAnalysis instances.'
                );
            }
        }

        $html = '<h3>' . self::escape('Hardening Recovery Analysis') . '</h3>';
        $html .= '<p>' . self::escape('Read-only reconciliation intelligence for incomplete hardening attempts. Nothing here changes anything.') . '</p>';

        if (count($analyses) === 0) {
            $html .= '<p>' . self::escape('No incomplete hardening attempts need review.') . '</p>';

            return $html;
        }

        $html .= '<ul>';

        foreach ($analyses as $analysis) {
            $line = $analysis->control_id()
                . ' — ' . self::classification_label($analysis->classification()->value())
                . ' — Current state: ' . $analysis->current_state_code()
                . ' — ' . self::eligibility_label($analysis->eligibility()->value())
                . ' — Analyzed: ' . self::format_time($analysis->analyzed_at());

            $html .= '<li>' . self::escape($line) . '</li>';
        }

        $html .= '</ul>';
        $html .= '<p>' . self::escape('Journal evidence alone never authorizes action. Fresh inspection, desired policy, captured before-state, and a control-specific policy were combined for each entry above.') . '</p>';

        return $html;
    }

    public function render_unavailable(bool $can_manage): string
    {
        if (!$can_manage) {
            return '<p>' . self::escape('You are not allowed to manage these settings.') . '</p>';
        }

        $html = '<h3>' . self::escape('Hardening Recovery Analysis') . '</h3>';
        $html .= '<p>' . self::escape('Recovery analysis is temporarily unavailable.') . '</p>';

        return $html;
    }

    public static function classification_label(string $classification): string
    {
        switch ($classification) {
            case HardeningRecoveryClassification::NO_ACTION_NEEDED:
                return 'No action needed';
            case HardeningRecoveryClassification::LIKELY_APPLIED:
                return 'Likely applied';
            case HardeningRecoveryClassification::LIKELY_NOT_APPLIED:
                return 'Likely not applied';
            case HardeningRecoveryClassification::STATE_DIVERGED:
                return 'State diverged — manual review required';
            case HardeningRecoveryClassification::UNSAFE_TO_RECOVER:
                return 'Unsafe to recover — manual review required';
            default:
                return 'Unable to determine current state';
        }
    }

    public static function eligibility_label(string $eligibility): string
    {
        switch ($eligibility) {
            case HardeningRecoveryEligibility::MANUAL_REVIEW_ONLY:
                return 'Manual review only — no automatic recovery available';
            case HardeningRecoveryEligibility::POTENTIALLY_RECOVERABLE:
                return 'Potentially recoverable in a future reviewed workflow — not executable here';
            default:
                return 'No automatic recovery available';
        }
    }

    private static function format_time(\DateTimeImmutable $at): string
    {
        return $at->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s') . ' UTC';
    }

    private static function escape(string $text): string
    {
        if (function_exists('esc_html')) {
            return esc_html($text);
        }

        return htmlspecialchars($text, ENT_QUOTES, 'UTF-8');
    }
}
