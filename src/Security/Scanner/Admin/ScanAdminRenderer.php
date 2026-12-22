<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Admin;

use Kumaro\Shield\Security\Findings\Finding;
use Kumaro\Shield\Security\Findings\FindingPage;
use Kumaro\Shield\Security\Findings\FindingSourceType;
use Kumaro\Shield\Security\Findings\FindingStatus;
use Kumaro\Shield\Security\Scanner\Run\ScanProgressSnapshot;
use Kumaro\Shield\Security\Scanner\Run\ScanRun;
use Kumaro\Shield\Security\Scanner\Run\ScanRunStatus;

/**
 * Scan administration HTML renderer (WP1-A scan status and
 * findings presentation).
 *
 * Pure string building over the view-service read model — no
 * I/O, no queries, no policy. All output escaped; all notice
 * codes resolve through ScanAdminNotices.
 *
 * Honesty rules (CTO-01): findings are labeled by evidence
 * family — integrity difference, suspicious pattern,
 * heuristic indicator, suspicious placement — and nothing
 * here claims confirmed malware. An empty findings list
 * reads as "no findings recorded" only after a COMPLETED
 * scan; any other coverage state carries an explicit banner
 * that the results are incomplete.
 */
final class ScanAdminRenderer
{
    /**
     * @param array{active:ScanRun|null,run_available:bool,snapshot:ScanProgressSnapshot|null,findings:FindingPage|null,findings_available:bool,status_filter:string|null,source_filter:string|null,offset:int} $summary
     * @param callable $time_formatter Receives a UTC instant, returns display text.
     * @param array{code:string,kind:string}|null $notice
     */
    public function render_summary(
        array $summary,
        string $nonce,
        callable $time_formatter,
        string $page_slug,
        ?array $notice = null
    ): string {
        $html = '<h2>' . self::escape('Security scan') . '</h2>';

        if ($notice !== null) {
            $html .= $this->notice_html($notice);
        }

        $html .= $this->status_html($summary, $nonce);

        $html .= '<h3>' . self::escape('Findings') . '</h3>';
        $html .= $this->findings_html($summary, $nonce, $time_formatter, $page_slug);

        return $html;
    }

    /**
     * @param array<mixed> $notice
     */
    public function notice_html(array $notice): string
    {
        $code = isset($notice['code']) && is_string($notice['code']) ? $notice['code'] : '';
        $kind = isset($notice['kind']) && is_string($notice['kind']) ? $notice['kind'] : ScanAdminResult::KIND_INFO;

        $message = ScanAdminNotices::message($code);

        if ($message === null) {
            $message = ScanAdminNotices::fallback();
        }

        $class = 'notice notice-info';

        if ($kind === ScanAdminResult::KIND_SUCCESS) {
            $class = 'notice notice-success';
        } elseif ($kind === ScanAdminResult::KIND_ERROR) {
            $class = 'notice notice-error';
        }

        return '<div class="' . $class . '"><p>' . self::escape($message) . '</p></div>';
    }

    /**
     * @param array{active:ScanRun|null,run_available:bool,snapshot:ScanProgressSnapshot|null} $summary
     */
    private function status_html(array $summary, string $nonce): string
    {
        if (!$summary['run_available']) {
            return '<p>' . self::escape('Scan status is temporarily unavailable.') . '</p>';
        }

        $active   = $summary['active'];
        $snapshot = $summary['snapshot'];

        if ($active !== null) {
            return $this->active_run_html($active, $nonce);
        }

        if ($snapshot !== null) {
            return $this->snapshot_html($snapshot, $nonce);
        }

        $html = '<p>' . self::escape('No scans have run yet. A scan examines site files for integrity differences, suspicious patterns, and suspicious placement.') . '</p>';

        return $html . $this->start_form_html($nonce);
    }

    private function active_run_html(ScanRun $run, string $nonce): string
    {
        $status = $run->status();

        $label = 'Scan in progress.';
        if ($status === ScanRunStatus::QUEUED) {
            $label = 'Scan queued — the first batch starts shortly.';
        } elseif ($status === ScanRunStatus::RUNNING) {
            $label = 'Scan running — examining files.';
        } elseif ($status === ScanRunStatus::PAUSED) {
            $label = 'Scan paused between batches — continues automatically.';
        }

        $html = '<p><strong>' . self::escape($label) . '</strong></p>';
        $html .= '<p>' . self::escape(sprintf(
            'Progress: %s files and %s directories examined in %s batches (scan %s).',
            number_format($run->entries()),
            number_format($run->directories()),
            number_format($run->batch_count()),
            substr($run->id(), 0, 8)
        )) . '</p>';

        $html .= '<form method="post" action="">';
        $html .= '<input type="hidden" name="' . self::escape_attr(ScanAdminController::NONCE_FIELD) . '" value="' . self::escape_attr($nonce) . '" />';
        $html .= '<input type="hidden" name="' . self::escape_attr(ScanAdminController::FIELD_ACTION) . '" value="' . self::escape_attr(ScanAdminController::ACTION_RESUME) . '" />';
        $html .= '<p><input type="submit" class="button" value="' . self::escape_attr('Resume scan now') . '" /></p>';
        $html .= '</form>';

        $html .= '<form method="post" action="" onsubmit="return confirm(\''
            . self::escape_attr('Cancel the running scan? Completed batches keep their recorded findings.')
            . '\');">';
        $html .= '<input type="hidden" name="' . self::escape_attr(ScanAdminController::NONCE_FIELD) . '" value="' . self::escape_attr($nonce) . '" />';
        $html .= '<input type="hidden" name="' . self::escape_attr(ScanAdminController::FIELD_ACTION) . '" value="' . self::escape_attr(ScanAdminController::ACTION_CANCEL) . '" />';
        $html .= '<input type="hidden" name="' . self::escape_attr(ScanAdminController::FIELD_RUN_ID) . '" value="' . self::escape_attr($run->id()) . '" />';
        $html .= '<p><input type="submit" class="button" value="' . self::escape_attr('Cancel scan') . '" /></p>';
        $html .= '</form>';

        return $html;
    }

    private function snapshot_html(ScanProgressSnapshot $snapshot, string $nonce): string
    {
        $status = $snapshot->status();

        if ($status === ScanRunStatus::COMPLETED) {
            $label = 'Last scan completed.';
        } elseif ($status === ScanRunStatus::PARTIAL) {
            $label = 'Last scan partially completed — some areas could not be covered.';
        } elseif ($status === ScanRunStatus::FAILED) {
            $label = 'Last scan failed before finishing.';
        } elseif ($status === ScanRunStatus::CANCELLED) {
            $label = 'Last scan was cancelled.';
        } else {
            $label = 'Last scan did not finish.';
        }

        $html = '<p><strong>' . self::escape($label) . '</strong></p>';
        $html .= '<p>' . self::escape(sprintf(
            'Examined %s files and %s directories in %s batches.',
            number_format($snapshot->entries()),
            number_format($snapshot->directories()),
            number_format($snapshot->batch_count())
        )) . '</p>';

        if ($snapshot->degraded()) {
            $html .= '<p><strong>' . self::escape(
                'Scan evidence may be incomplete: some files could not be evaluated or verified during the scan.'
            ) . '</strong></p>';
        }

        $limit_note = self::limit_note($snapshot->limit_reason());

        if ($limit_note !== null) {
            $html .= '<p>' . self::escape($limit_note) . '</p>';
        }

        $failure_note = self::failure_note($snapshot->failure_code());

        if ($failure_note !== null) {
            $html .= '<p>' . self::escape($failure_note) . '</p>';
        }

        return $html . $this->start_form_html($nonce);
    }

    private function start_form_html(string $nonce): string
    {
        $html = '<form method="post" action="">';
        $html .= '<input type="hidden" name="' . self::escape_attr(ScanAdminController::NONCE_FIELD) . '" value="' . self::escape_attr($nonce) . '" />';
        $html .= '<input type="hidden" name="' . self::escape_attr(ScanAdminController::FIELD_ACTION) . '" value="' . self::escape_attr(ScanAdminController::ACTION_START) . '" />';
        $html .= '<p><input type="submit" class="button button-primary" value="' . self::escape_attr('Start scan') . '" /></p>';
        $html .= '</form>';

        return $html;
    }

    /**
     * @param array{active:ScanRun|null,snapshot:ScanProgressSnapshot|null,findings:FindingPage|null,findings_available:bool,status_filter:string|null,source_filter:string|null,offset:int} $summary
     * @param callable $time_formatter
     */
    private function findings_html(
        array $summary,
        string $nonce,
        callable $time_formatter,
        string $page_slug
    ): string {
        if (!$summary['findings_available'] || $summary['findings'] === null) {
            return '<p>' . self::escape('Findings are temporarily unavailable.') . '</p>';
        }

        $html = $this->coverage_banner_html($summary['active'], $summary['snapshot']);
        $html .= $this->filter_form_html($summary, $page_slug);

        $page  = $summary['findings'];
        $items = $page->items();

        if ($items === []) {
            if ($summary['status_filter'] !== null || $summary['source_filter'] !== null || $summary['offset'] > 0) {
                return $html . '<p>' . self::escape('No findings match these filters.') . '</p>';
            }

            if ($summary['active'] === null
                && $summary['snapshot'] !== null
                && $summary['snapshot']->status() === ScanRunStatus::COMPLETED
                && !$summary['snapshot']->degraded()
            ) {
                return $html . '<p>' . self::escape('No findings recorded.') . '</p>';
            }

            return $html . '<p>' . self::escape('No findings recorded yet.') . '</p>';
        }

        $html .= '<table class="widefat striped"><thead><tr>';
        $html .= '<th>' . self::escape('Severity') . '</th>';
        $html .= '<th>' . self::escape('Type') . '</th>';
        $html .= '<th>' . self::escape('File') . '</th>';
        $html .= '<th>' . self::escape('Evidence') . '</th>';
        $html .= '<th>' . self::escape('Status') . '</th>';
        $html .= '<th>' . self::escape('Last seen') . '</th>';
        $html .= '<th>' . self::escape('Review') . '</th>';
        $html .= '</tr></thead><tbody>';

        foreach ($items as $finding) {
            $html .= $this->finding_row_html($finding, $nonce, $time_formatter);
        }

        $html .= '</tbody></table>';
        $html .= $this->pagination_html($summary, $page_slug);

        return $html;
    }

    private function coverage_banner_html(?ScanRun $active, ?ScanProgressSnapshot $snapshot): string
    {
        if ($active !== null) {
            return '<p><strong>' . self::escape(
                'A scan is in progress: findings below are partial and still growing.'
            ) . '</strong></p>';
        }

        if ($snapshot === null) {
            return '<p>' . self::escape(
                'No scan has completed yet: findings from earlier scans, if any, are shown below.'
            ) . '</p>';
        }

        if ($snapshot->status() === ScanRunStatus::COMPLETED && !$snapshot->degraded()) {
            return '';
        }

        return '<p><strong>' . self::escape(
            'The last scan did not fully complete: these findings are incomplete, not a clean bill of health.'
        ) . '</strong></p>';
    }

    /**
     * @param array{status_filter:string|null,source_filter:string|null,offset:int} $summary
     */
    private function filter_form_html(array $summary, string $page_slug): string
    {
        $status_options = [
            ''                              => 'All statuses',
            FindingStatus::OPEN             => 'Open',
            FindingStatus::ACKNOWLEDGED     => 'Acknowledged',
            FindingStatus::RESOLVED         => 'Resolved',
        ];

        $source_options = [
            ''                                        => 'All types',
            FindingSourceType::CORE_INTEGRITY         => 'Integrity: WordPress core',
            FindingSourceType::COMPONENT_INTEGRITY    => 'Integrity: plugin/theme',
            FindingSourceType::PLACEMENT              => 'Suspicious file placement',
            FindingSourceType::SIGNATURE              => 'Suspicious code pattern',
            FindingSourceType::HEURISTIC              => 'Heuristic indicator',
        ];

        $html = '<form method="get" action="">';
        $html .= '<input type="hidden" name="page" value="' . self::escape_attr($page_slug) . '" />';
        $html .= '<p><label>' . self::escape('Status') . ' ';
        $html .= '<select name="kss_finding_status">';

        foreach ($status_options as $value => $label) {
            $selected = ($summary['status_filter'] === $value || ($summary['status_filter'] === null && $value === ''))
                ? ' selected="selected"'
                : '';

            $html .= '<option value="' . self::escape_attr($value) . '"' . $selected . '>'
                . self::escape($label) . '</option>';
        }

        $html .= '</select></label> ';
        $html .= '<label>' . self::escape('Type') . ' ';
        $html .= '<select name="kss_finding_source">';

        foreach ($source_options as $value => $label) {
            $selected = ($summary['source_filter'] === $value || ($summary['source_filter'] === null && $value === ''))
                ? ' selected="selected"'
                : '';

            $html .= '<option value="' . self::escape_attr($value) . '"' . $selected . '>'
                . self::escape($label) . '</option>';
        }

        $html .= '</select></label> ';
        $html .= '<input type="submit" class="button" value="' . self::escape_attr('Filter') . '" /></p>';
        $html .= '</form>';

        return $html;
    }

    /**
     * @param callable $time_formatter
     */
    private function finding_row_html(Finding $finding, string $nonce, callable $time_formatter): string
    {
        $seen = new \DateTimeImmutable('@' . $finding->last_seen_at());

        try {
            $formatted = call_user_func($time_formatter, $seen);
        } catch (\Throwable $exception) {
            $formatted = null;
        }

        if (!is_string($formatted) || $formatted === '') {
            $formatted = $seen->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s') . ' UTC';
        }

        $html = '<tr>';
        $html .= '<td>' . self::escape($finding->severity()) . '</td>';
        $html .= '<td>' . self::escape(self::source_label($finding->source_type())) . '</td>';
        $html .= '<td><code>' . self::escape($finding->relative_path()) . '</code></td>';
        $html .= '<td><strong>' . self::escape($finding->title()) . '</strong><br />'
            . self::escape($finding->summary())
            . '<br /><em>' . self::escape('Confidence: ' . $finding->confidence()) . '</em></td>';
        $html .= '<td>' . self::escape($finding->status()) . '</td>';
        $html .= '<td>' . self::escape($formatted) . '</td>';
        $html .= '<td>' . $this->review_cell_html($finding, $nonce) . '</td>';
        $html .= '</tr>';

        return $html;
    }

    private function review_cell_html(Finding $finding, string $nonce): string
    {
        if ($finding->status() !== FindingStatus::OPEN) {
            $reason = $finding->review_reason();

            if (is_string($reason) && $reason !== '') {
                return self::escape($reason);
            }

            return self::escape('—');
        }

        $html = '<form method="post" action="">';
        $html .= '<input type="hidden" name="' . self::escape_attr(ScanAdminController::NONCE_FIELD) . '" value="' . self::escape_attr($nonce) . '" />';
        $html .= '<input type="hidden" name="' . self::escape_attr(ScanAdminController::FIELD_ACTION) . '" value="' . self::escape_attr(ScanAdminController::ACTION_ACKNOWLEDGE) . '" />';
        $html .= '<input type="hidden" name="' . self::escape_attr(ScanAdminController::FIELD_FINDING_ID) . '" value="' . self::escape_attr((string) $finding->id()) . '" />';
        $html .= '<input type="text" name="' . self::escape_attr(ScanAdminController::FIELD_REASON) . '" maxlength="500" required="required" placeholder="' . self::escape_attr('Review note') . '" /> ';
        $html .= '<input type="submit" class="button" value="' . self::escape_attr('Acknowledge') . '" />';
        $html .= '</form>';

        return $html;
    }

    /**
     * @param array{status_filter:string|null,source_filter:string|null,offset:int,findings:FindingPage|null} $summary
     */
    private function pagination_html(array $summary, string $page_slug): string
    {
        $page = $summary['findings'];

        if ($page === null) {
            return '';
        }

        $total  = $page->total();
        $limit  = $page->limit();
        $offset = $page->offset();

        if ($total === 0) {
            return '';
        }

        $from = $offset + 1;
        $to   = $offset + $limit;

        if ($to > $total) {
            $to = $total;
        }

        $html = '<p>' . self::escape(sprintf('Showing %s–%s of %s.', number_format($from), number_format($to), number_format($total))) . ' ';

        $base = [
            'page'               => $page_slug,
            'kss_finding_status' => $summary['status_filter'] === null ? '' : $summary['status_filter'],
            'kss_finding_source' => $summary['source_filter'] === null ? '' : $summary['source_filter'],
        ];

        if ($offset > 0) {
            $prev = $offset - $limit;

            if ($prev < 0) {
                $prev = 0;
            }

            $html .= '<a href="?' . self::escape_attr(http_build_query($base + ['kss_finding_offset' => $prev])) . '">'
                . self::escape('Previous') . '</a> ';
        }

        if ($to < $total) {
            $html .= '<a href="?' . self::escape_attr(http_build_query($base + ['kss_finding_offset' => $offset + $limit])) . '">'
                . self::escape('Next') . '</a>';
        }

        return $html . '</p>';
    }

    private static function source_label(string $source_type): string
    {
        if ($source_type === FindingSourceType::CORE_INTEGRITY) {
            return 'Integrity: WordPress core';
        }

        if ($source_type === FindingSourceType::COMPONENT_INTEGRITY) {
            return 'Integrity: plugin/theme';
        }

        if ($source_type === FindingSourceType::PLACEMENT) {
            return 'Suspicious file placement';
        }

        if ($source_type === FindingSourceType::SIGNATURE) {
            return 'Suspicious code pattern';
        }

        if ($source_type === FindingSourceType::HEURISTIC) {
            return 'Heuristic indicator';
        }

        return $source_type;
    }

    private static function limit_note(?string $limit_reason): ?string
    {
        if ($limit_reason === null) {
            return null;
        }

        $notes = [
            'symlink_skipped'    => 'Some symlinked paths were skipped for safety.',
            'unsafe_target'      => 'Some paths could not be verified safely and were skipped.',
            'unreadable_subtree' => 'Some directories could not be read.',
            'depth_limit'        => 'Some deeply nested paths exceeded the traversal depth.',
            'hard_limit'         => 'The scan reached its safety size limit.',
        ];

        return array_key_exists($limit_reason, $notes) ? $notes[$limit_reason] : null;
    }

    private static function failure_note(?string $failure_code): ?string
    {
        if ($failure_code === null) {
            return null;
        }

        $notes = [
            'root_lost'         => 'The site directory became unreadable during the scan.',
            'root_changed'      => 'The site directory changed during the scan.',
            'scope_lost'        => 'The scan scope became unavailable during the scan.',
            'scope_unavailable' => 'The scan scope could not be read.',
            'cursor_invalid'    => 'The scan position became invalid and the run stopped safely.',
            'callback_failed'   => 'File evaluation failed unexpectedly and the run stopped safely.',
            'hard_limit'        => 'The scan reached its safety size limit.',
            'internal_invariant' => 'The scan stopped on an internal consistency check.',
        ];

        if (array_key_exists($failure_code, $notes)) {
            return $notes[$failure_code];
        }

        return 'The scan stopped before finishing.';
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
