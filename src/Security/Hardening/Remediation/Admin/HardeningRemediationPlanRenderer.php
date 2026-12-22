<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation\Admin;

use Kumaro\Shield\Security\Hardening\HardeningStatus;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationPlan;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationPlanStatus;

/**
 * Read-only remediation-planning renderer (M4.2 planning).
 *
 * Pure presentation of typed plans: control title, current
 * status, remediation availability, impact, reversibility, short
 * explanation, and manual instructions where a manual strategy
 * exists — fully escaped. No execution buttons, no forms, no
 * toggles, no links that change anything. Wording never implies
 * a change was made or can be made from here.
 */
final class HardeningRemediationPlanRenderer
{
    /**
     * @param array<mixed> $plans Typed remediation plans; each one is validated.
     * @param bool $automatic_available Whether any control is automatically executable.
     *
     * @throws \InvalidArgumentException When a non-plan entry is given.
     */
    public function render_section(array $plans, bool $automatic_available = false): string
    {
        foreach ($plans as $plan) {
            if (!$plan instanceof HardeningRemediationPlan) {
                throw new \InvalidArgumentException(
                    'Remediation plan entries must be HardeningRemediationPlan instances.'
                );
            }
        }

        $html = '<h3>' . self::escape('Remediation Planning') . '</h3>';
        $html .= '<p>' . self::escape('Planning only. Kumaro Shield can assess these controls, and nothing here changes any setting.') . '</p>';

        if (!$automatic_available) {
            $html .= '<p>' . self::escape('Automatic hardening execution is not yet available for the current control set. Manual remediation plans remain available.') . '</p>';
        } else {
            $html .= '<p>' . self::escape('One limited pilot control supports administrator-confirmed execution. All other controls remain manual or unsupported.') . '</p>';
        }

        if (count($plans) === 0) {
            $html .= '<p>' . self::escape('No remediation plans are available.') . '</p>';

            return $html;
        }

        $html .= '<ul>';

        foreach ($plans as $plan) {
            $line = $plan->control()->title()
                . ' — Current status: ' . self::assessment_label($plan->assessment()->status()->value())
                . ' — ' . self::availability_label($plan)
                . ' — Impact: ' . self::word_label($plan->impact())
                . ' — Reversibility: ' . self::phrase_label($plan->reversibility())
                . ' — ' . $plan->explanation();

            $html .= '<li>' . self::escape($line);

            $action = $plan->action();

            if ($action !== null && $action->manual() !== null) {
                $manual = $action->manual();
                $html .= '<p>' . self::escape($manual->title()) . '</p>';
                $html .= '<p>' . self::escape($manual->instructions()) . '</p>';
                $html .= '<p>' . self::escape($manual->verification()) . '</p>';
            }

            $html .= '</li>';
        }

        $html .= '</ul>';

        return $html;
    }

    private static function availability_label(HardeningRemediationPlan $plan): string
    {
        switch ($plan->status()->value()) {
            case HardeningRemediationPlanStatus::NOT_REQUIRED:
                return 'No change required';
            case HardeningRemediationPlanStatus::BLOCKED:
                return 'Blocked';
            case HardeningRemediationPlanStatus::READY:
                $action = $plan->action();

                if ($action !== null && $action->is_manual()) {
                    return 'Manual action required';
                }

                return 'Ready for future remediation';
            default:
                return 'Automatic remediation not supported';
        }
    }

    private static function assessment_label(string $status): string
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
}
