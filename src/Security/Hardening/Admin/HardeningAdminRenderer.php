<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

use Kumaro\Shield\Security\Hardening\HardeningStatus;
use Kumaro\Shield\Security\Hardening\ManualRemediation\HardeningManualRemediationCase;
use Kumaro\Shield\Security\Hardening\ManualRemediation\HardeningManualRemediationStatus;
use Kumaro\Shield\Security\Hardening\Recovery\Admin\HardeningRecoveryAnalysisRenderer;
use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryClassification;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationPlan;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationPlanStatus;
use Kumaro\Shield\Security\Hardening\Review\HardeningRecoveryDisposition;

/**
 * Hardening operations page renderer (M4.8 administration).
 *
 * Pure presentation over one prepared overview: summary counts,
 * attention-ordered rows, a control table, incomplete attempts,
 * read-only recovery review and manual remediation history
 * (CTO-02 essential evidence), and recent hardening activity.
 * Review and tracking ACTIONS are Pro-exclusive (KSS-OD-FP-01
 * D3) and render no forms here. Fully escaped; status is
 * always words, never color alone; tables carry headings.
 * Viewing renders only — no repository calls, no writes, no
 * events. Empty and unavailable states stay distinct so a
 * failure can never read as "everything is fine".
 */
final class HardeningAdminRenderer
{
    /**
     * @param HardeningAdminOverview $overview Prepared read model; never modified.
     * @param array<mixed>|null $notice Bounded action feedback, if any; validated before use.
     */
    public function render(
        HardeningAdminOverview $overview,
        ?array $notice = null
    ): string {
        if (!$overview->is_authorized()) {
            return '<p>' . self::escape('You are not allowed to manage these settings.') . '</p>';
        }

        $html = '<h2>' . self::escape('Hardening Operations') . '</h2>';
        $html .= '<p>' . self::escape('One operations view over hardening assessment, remediation guidance, incomplete attempts, recovery analysis, and recorded review and tracking history. Review and tracking history is read-only here.') . '</p>';
        $html .= $this->notice_html($notice);
        $html .= $this->summary_html($overview);
        $html .= $this->attention_html($overview);
        $html .= $this->controls_html($overview);
        $html .= $this->attempts_html($overview);
        $html .= $this->review_html($overview);
        $html .= $this->manual_html($overview);
        $html .= $this->activity_html($overview);

        return $html;
    }

    /**
     * @param array<mixed>|null $notice
     */
    private function notice_html(?array $notice): string
    {
        if ($notice === null) {
            return '';
        }

        $code = isset($notice['code']) && is_string($notice['code']) ? $notice['code'] : '';
        $kind = isset($notice['kind']) && is_string($notice['kind']) ? $notice['kind'] : '';

        $message = HardeningAdminNotices::message($code);

        if ($message === null) {
            $message = HardeningAdminNotices::fallback();
        }

        if ($kind === HardeningAdminActionResult::KIND_SUCCESS) {
            $class = 'notice-success';
        } elseif ($kind === HardeningAdminActionResult::KIND_INFO) {
            $class = 'notice-info';
        } else {
            $class = 'notice-error';
        }

        return '<div class="notice ' . $class . '"><p>' . self::escape($message) . '</p></div>';
    }

    private function summary_html(HardeningAdminOverview $overview): string
    {
        $html = '<h3>' . self::escape('Hardening Summary') . '</h3>';

        if (!$overview->assessments_available()) {
            $html .= '<p>' . self::escape('Hardening summary is temporarily unavailable.') . '</p>';

            return $html;
        }

        $summary = $overview->summary();

        $html .= '<p>' . self::escape(sprintf(
            '%d of %d hardening controls currently compliant.',
            $summary->compliant(),
            $summary->total_controls()
        )) . '</p>';
        $html .= '<ul>';
        $html .= '<li>' . self::escape(sprintf('Total controls: %d', $summary->total_controls())) . '</li>';
        $html .= '<li>' . self::escape(sprintf('Compliant: %d', $summary->compliant())) . '</li>';
        $html .= '<li>' . self::escape(sprintf('Non-compliant: %d', $summary->non_compliant())) . '</li>';
        $html .= '<li>' . self::escape(sprintf('Indeterminate: %d', $summary->indeterminate())) . '</li>';
        $html .= '<li>' . self::escape(sprintf('Unsupported: %d', $summary->unsupported())) . '</li>';
        $html .= '</ul>';
        $html .= '<p>' . self::escape('Counts describe seven hardening controls only.') . '</p>';

        return $html;
    }

    private function attention_html(HardeningAdminOverview $overview): string
    {
        $html = '<h3>' . self::escape('Needs Attention') . '</h3>';

        if (!$overview->assessments_available() || !$overview->journal_available()) {
            $html .= '<p>' . self::escape('Attention ordering is temporarily unavailable.') . '</p>';

            return $html;
        }

        $action = [];
        $review = [];

        foreach ($overview->controls() as $row) {
            if ($row->attention() === HardeningAttention::INFORMATIONAL) {
                continue;
            }

            $line = $row->control()->title() . ' — ' . HardeningAttention::label($row->attention())
                . ' — ' . $this->control_reason($row);

            if ($row->attention() === HardeningAttention::ACTION_REQUIRED) {
                $action[] = $line;
            } else {
                $review[] = $line;
            }
        }

        foreach ($overview->attempts() as $attempt) {
            if ($attempt->attention() === HardeningAttention::INFORMATIONAL) {
                continue;
            }

            $line = $attempt->control_title() . ' — ' . HardeningAttention::label($attempt->attention())
                . ' — ' . $this->attempt_reason($attempt);

            if ($attempt->attention() === HardeningAttention::ACTION_REQUIRED) {
                $action[] = $line;
            } else {
                $review[] = $line;
            }
        }

        if (count($action) === 0 && count($review) === 0) {
            $html .= '<p>' . self::escape('No controls need attention right now.') . '</p>';

            return $html;
        }

        $html .= '<ul>';

        foreach ($action as $line) {
            $html .= '<li>' . self::escape($line) . '</li>';
        }

        foreach ($review as $line) {
            $html .= '<li>' . self::escape($line) . '</li>';
        }

        $html .= '</ul>';

        return $html;
    }

    private function control_reason(HardeningAdminControlRow $row): string
    {
        $assessment = $row->assessment();

        if ($assessment === null) {
            return 'assessment unavailable.';
        }

        if ($assessment->status()->value() === HardeningStatus::NON_COMPLIANT) {
            return 'is not compliant with its desired state.';
        }

        if ($assessment->status()->value() === HardeningStatus::INDETERMINATE) {
            return 'could not be assessed.';
        }

        return 'has an active manual remediation case.';
    }

    private function attempt_reason(HardeningAdminAttemptRow $attempt): string
    {
        $analysis = $attempt->analysis();

        if ($analysis === null) {
            return 'recovery analysis is unavailable; manual review required.';
        }

        $classification = $analysis->classification()->value();

        if ($classification === HardeningRecoveryClassification::STATE_DIVERGED
            || $classification === HardeningRecoveryClassification::UNSAFE_TO_RECOVER
            || $classification === HardeningRecoveryClassification::INDETERMINATE
        ) {
            return HardeningRecoveryAnalysisRenderer::classification_label($classification) . '; manual review required.';
        }

        if ($attempt->resolution() !== null) {
            return 'has a recorded decision and an active manual remediation case.';
        }

        return 'is awaiting administrative review.';
    }

    private function controls_html(HardeningAdminOverview $overview): string
    {
        $html = '<h3>' . self::escape('Hardening Controls') . '</h3>';

        if (!$overview->assessments_available()) {
            $html .= '<p>' . self::escape('Hardening controls are temporarily unavailable.') . '</p>';

            return $html;
        }

        if (count($overview->controls()) === 0) {
            $html .= '<p>' . self::escape('No hardening controls are registered.') . '</p>';

            return $html;
        }

        $html .= '<table><thead><tr>';
        $html .= '<th scope="col">' . self::escape('Control') . '</th>';
        $html .= '<th scope="col">' . self::escape('Category') . '</th>';
        $html .= '<th scope="col">' . self::escape('Current status') . '</th>';
        $html .= '<th scope="col">' . self::escape('Desired state') . '</th>';
        $html .= '<th scope="col">' . self::escape('Severity') . '</th>';
        $html .= '<th scope="col">' . self::escape('Operational guidance') . '</th>';
        $html .= '</tr></thead><tbody>';

        foreach ($overview->controls() as $row) {
            $assessment = $row->assessment();

            $html .= '<tr>';
            $html .= '<td>' . self::escape($row->control()->title()) . '</td>';
            $html .= '<td>' . self::escape(self::category_label($row->control()->category())) . '</td>';
            $html .= '<td>' . self::escape($assessment !== null ? self::status_label($assessment->status()->value()) : 'Unavailable') . '</td>';
            $html .= '<td>' . self::escape($assessment !== null ? $assessment->desired_state() : '—') . '</td>';
            $html .= '<td>' . self::escape(self::severity_label($row->control()->severity())) . '</td>';
            $html .= '<td>' . self::escape($this->guidance_text($overview, $row)) . '</td>';
            $html .= '</tr>';
        }

        $html .= '</tbody></table>';

        return $html;
    }

    private function guidance_text(HardeningAdminOverview $overview, HardeningAdminControlRow $row): string
    {
        if (!$overview->planning_available()) {
            return 'Remediation guidance temporarily unavailable.';
        }

        $plan = $row->plan();

        if ($plan === null) {
            return 'No remediation guidance available.';
        }

        $text = self::plan_availability_label($plan)
            . ' — Impact: ' . self::word_label($plan->impact())
            . ' — Reversibility: ' . self::phrase_label($plan->reversibility());

        $action = $plan->action();

        if ($action !== null && $action->manual() !== null) {
            $text .= ' — ' . $action->manual()->title();
        }

        return $text;
    }

    private function attempts_html(HardeningAdminOverview $overview): string
    {
        $html = '<h3>' . self::escape('Incomplete Hardening Attempts') . '</h3>';

        if (!$overview->journal_available()) {
            $html .= '<p>' . self::escape('Incomplete hardening attempts are temporarily unavailable.') . '</p>';

            return $html;
        }

        if (count($overview->attempts()) === 0) {
            $html .= '<p>' . self::escape('No incomplete hardening attempts.') . '</p>';

            return $html;
        }

        $html .= '<table><thead><tr>';
        $html .= '<th scope="col">' . self::escape('Started') . '</th>';
        $html .= '<th scope="col">' . self::escape('Control') . '</th>';
        $html .= '<th scope="col">' . self::escape('Execution state') . '</th>';
        $html .= '<th scope="col">' . self::escape('Recovery analysis') . '</th>';
        $html .= '<th scope="col">' . self::escape('Administrative review') . '</th>';
        $html .= '<th scope="col">' . self::escape('Manual remediation') . '</th>';
        $html .= '</tr></thead><tbody>';

        foreach ($overview->attempts() as $attempt) {
            $html .= '<tr>';
            $html .= '<td>' . self::escape(self::format_time($attempt->started_at())) . '</td>';
            $html .= '<td>' . self::escape($attempt->control_title()) . '</td>';
            $html .= '<td>' . self::escape('Started — outcome unknown. A started record does not prove any change happened.') . '</td>';
            $html .= '<td>' . self::escape($this->analysis_text($attempt)) . '</td>';
            $html .= '<td>' . self::escape($this->review_text($attempt)) . '</td>';
            $html .= '<td>' . self::escape($this->manual_text($attempt)) . '</td>';
            $html .= '</tr>';
        }

        $html .= '</tbody></table>';

        return $html;
    }

    private function analysis_text(HardeningAdminAttemptRow $attempt): string
    {
        $analysis = $attempt->analysis();

        if ($analysis === null) {
            return 'Recovery analysis unavailable.';
        }

        return HardeningRecoveryAnalysisRenderer::classification_label($analysis->classification()->value())
            . ' — ' . HardeningRecoveryAnalysisRenderer::eligibility_label($analysis->eligibility()->value());
    }

    private function review_text(HardeningAdminAttemptRow $attempt): string
    {
        $resolution = $attempt->resolution();

        if ($resolution === null) {
            return 'Awaiting review.';
        }

        return self::disposition_label($resolution->disposition()->value())
            . ' — ' . self::format_time($resolution->reviewed_at());
    }

    private function manual_text(HardeningAdminAttemptRow $attempt): string
    {
        $case = $attempt->manual_case();

        if ($case === null) {
            return 'Not tracked.';
        }

        $status = $case->status()->value();

        if ($status === HardeningManualRemediationStatus::VERIFIED_RESOLVED) {
            return 'Verified compliant — fresh state only, not proof the recorded attempt succeeded.';
        }

        if ($status === HardeningManualRemediationStatus::CLOSED_NO_CHANGE) {
            return 'Closed without compliance verification.';
        }

        return self::case_status_label($status);
    }

    /**
     * Read-only recovery review history (CTO-02): recorded
     * dispositions stay visible without Pro; recording new
     * dispositions is a Pro action and renders no form here.
     */
    private function review_html(HardeningAdminOverview $overview): string
    {
        $html = '<h3>' . self::escape('Recovery Review History') . '</h3>';

        if (!$overview->resolutions_available()) {
            return $html . '<p>' . self::escape('Review history is temporarily unavailable.') . '</p>';
        }

        $resolutions = $overview->recent_resolutions();

        if (count($resolutions) === 0) {
            return $html . '<p>' . self::escape('No recorded review decisions.') . '</p>';
        }

        $html .= '<ul>';

        foreach ($resolutions as $resolution) {
            $line = $resolution->control_id()
                . ' — ' . self::disposition_label($resolution->disposition()->value())
                . ' — Reviewed: ' . $resolution->analysis_classification()->value()
                . ' — ' . self::format_time($resolution->reviewed_at());

            $html .= '<li>' . self::escape($line) . '</li>';
        }

        return $html . '</ul>';
    }

    /**
     * Read-only manual remediation history (CTO-02): tracked
     * cases stay visible without Pro; opening and
     * transitioning cases are Pro actions and render no
     * forms here.
     */
    private function manual_html(HardeningAdminOverview $overview): string
    {
        $html = '<h3>' . self::escape('Manual Remediation History') . '</h3>';

        if (!$overview->manual_available()) {
            return $html . '<p>' . self::escape('Remediation history is temporarily unavailable.') . '</p>';
        }

        $active   = $overview->active_cases();
        $terminal = $overview->terminal_cases();

        if (count($active) === 0 && count($terminal) === 0) {
            return $html . '<p>' . self::escape('No tracked manual remediation cases.') . '</p>';
        }

        if (count($active) > 0) {
            $html .= '<h4>' . self::escape('Open cases') . '</h4><ul>';

            foreach ($active as $case) {
                $html .= '<li>' . self::escape($this->case_line($case)) . '</li>';
            }

            $html .= '</ul>';
        }

        if (count($terminal) > 0) {
            $html .= '<h4>' . self::escape('Closed cases') . '</h4><ul>';

            foreach ($terminal as $case) {
                $html .= '<li>' . self::escape($this->case_line($case)) . '</li>';
            }

            $html .= '</ul>';
        }

        return $html;
    }

    private function case_line(HardeningManualRemediationCase $case): string
    {
        return $case->control_id()
            . ' — ' . self::case_status_label($case->status()->value())
            . ' — Updated: ' . self::format_time($case->updated_at());
    }

    /**
     * Free-owned disposition wording for recorded history
     * (past-tense nouns; the Pro renderer uses action verbs
     * on its decision forms).
     */
    private static function disposition_label(string $disposition): string
    {
        switch ($disposition) {
            case HardeningRecoveryDisposition::NO_ACTION_REQUIRED:
                return 'No action required';
            case HardeningRecoveryDisposition::MANUAL_REMEDIATION_REQUIRED:
                return 'Manual remediation required';
            case HardeningRecoveryDisposition::ACKNOWLEDGED:
                return 'Acknowledged';
            case HardeningRecoveryDisposition::SUPERSEDED:
                return 'Superseded';
            default:
                return 'Unknown decision';
        }
    }

    /**
     * Free-owned case-status wording, mirroring the Pro
     * renderer so tracked history reads identically in
     * both editions.
     */
    private static function case_status_label(string $status): string
    {
        switch ($status) {
            case HardeningManualRemediationStatus::OPEN:
                return 'Open';
            case HardeningManualRemediationStatus::IN_PROGRESS:
                return 'In progress';
            case HardeningManualRemediationStatus::VERIFIED_RESOLVED:
                return 'Verified resolved';
            case HardeningManualRemediationStatus::CLOSED_NO_CHANGE:
                return 'Closed without change';
            default:
                return 'Unknown state';
        }
    }

    private function activity_html(HardeningAdminOverview $overview): string
    {
        $html = '<h3>' . self::escape('Recent Hardening Activity') . '</h3>';
        $html .= '<p>' . self::escape('Newest first, at most 20 recent hardening governance events.') . '</p>';

        if (!$overview->activity_available()) {
            $html .= '<p>' . self::escape('Recent hardening activity is temporarily unavailable.') . '</p>';

            return $html;
        }

        if (count($overview->activity()) === 0) {
            $html .= '<p>' . self::escape('No recent hardening governance activity.') . '</p>';

            return $html;
        }

        $html .= '<ul>';

        foreach ($overview->activity() as $row) {
            $line = $row['title'] . ' — ' . $row['occurred_at'];

            if ($row['detail'] !== null) {
                $line .= ' — ' . $row['detail'];
            }

            $html .= '<li>' . self::escape($line) . '</li>';
        }

        $html .= '</ul>';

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

    private static function category_label(string $category): string
    {
        return ucfirst(str_replace('_', ' ', $category));
    }

    private static function severity_label(string $severity): string
    {
        return ucfirst($severity);
    }

    private static function plan_availability_label(HardeningRemediationPlan $plan): string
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

    private static function word_label(string $value): string
    {
        return ucfirst($value);
    }

    private static function phrase_label(string $value): string
    {
        return ucfirst(str_replace('_', ' ', $value));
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
