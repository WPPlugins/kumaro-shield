<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;
use Kumaro\Shield\Security\Hardening\HardeningStatus;

/**
 * Read-only hardening status renderer (M4.1 detection foundation).
 *
 * Pure presentation of typed assessments: control title, status,
 * and short explanation per entry — fully escaped, with no
 * remediation buttons, no toggles, no forms, and no links that
 * change anything. Detection only: the renderer cannot mutate
 * state by construction (it receives values, never writers).
 */
final class HardeningStatusRenderer
{
    /**
     * @param array<mixed> $assessments Typed assessment results; each one is validated.
     *
     * @throws \InvalidArgumentException When a non-assessment entry is given.
     */
    public function render_section(array $assessments): string
    {
        foreach ($assessments as $assessment) {
            if (!$assessment instanceof HardeningAssessment) {
                throw new \InvalidArgumentException(
                    'Hardening status entries must be HardeningAssessment instances.'
                );
            }
        }

        $html = '<h3>' . self::escape('Hardening Status') . '</h3>';
        $html .= '<p>' . self::escape('Detection only. Nothing here changes these settings; each entry compares the current value with the desired value.') . '</p>';

        if (count($assessments) === 0) {
            $html .= '<p>' . self::escape('No hardening controls are registered.') . '</p>';

            return $html;
        }

        $html .= '<ul>';

        foreach ($assessments as $assessment) {
            $line = $assessment->control()->title()
                . ' — ' . self::status_label($assessment->status()->value())
                . ' — ' . $assessment->explanation();

            $html .= '<li>' . self::escape($line) . '</li>';
        }

        $html .= '</ul>';
        $html .= '<p>' . self::escape('Each entry reflects one local setting. Compliant entries do not imply the whole site is safe.') . '</p>';

        return $html;
    }

    private static function status_label(string $status): string
    {
        switch ($status) {
            case HardeningStatus::COMPLIANT:
                return 'Compliant';
            case HardeningStatus::NON_COMPLIANT:
                return 'Non-compliant';
            case HardeningStatus::UNSUPPORTED:
                return 'Unsupported';
            default:
                return 'Indeterminate';
        }
    }

    private static function escape(string $text): string
    {
        if (function_exists('esc_html')) {
            return esc_html($text);
        }

        return htmlspecialchars($text, ENT_QUOTES, 'UTF-8');
    }
}
