<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Activity;

/**
 * Security activity HTML renderer (WP1-B activity section).
 *
 * Pure string building over presenter rows — no I/O, no
 * queries. All output escaped. Carries the monitor-only
 * banner (CTO-10) on every render, plus meaningful empty,
 * failed, and unavailable states.
 */
final class SecurityActivityRenderer
{
    /**
     * @param array<int,array{title:string,severity:string,occurred_at:string,source:string,detail:string|null}> $rows
     */
    public function render_section(
        array $rows,
        string $family,
        int $limit,
        bool $available,
        string $page_slug
    ): string {
        $html = '<h2>' . self::escape('Security activity') . '</h2>';
        $html .= '<p><strong>' . self::escape(
            'Monitor-only detection: Kumaro Shield observes and records suspicious requests but does not block them. No firewall enforcement is active.'
        ) . '</strong></p>';

        if (!$available) {
            return $html . '<p>' . self::escape('Security activity is temporarily unavailable.') . '</p>';
        }

        $html .= $this->filter_html($family, $limit, $page_slug);

        if ($rows === []) {
            if ($family === SecurityActivityQuery::FAMILY_ALL) {
                return $html . '<p>' . self::escape(
                    'No security activity recorded yet. Request monitoring and abuse detection record events here as they observe traffic.'
                ) . '</p>';
            }

            return $html . '<p>' . self::escape('No security activity matches this filter yet.') . '</p>';
        }

        $html .= '<table class="widefat striped"><thead><tr>';
        $html .= '<th>' . self::escape('Severity') . '</th>';
        $html .= '<th>' . self::escape('Event') . '</th>';
        $html .= '<th>' . self::escape('Detail') . '</th>';
        $html .= '<th>' . self::escape('Time') . '</th>';
        $html .= '</tr></thead><tbody>';

        foreach ($rows as $row) {
            $html .= '<tr>';
            $html .= '<td>' . self::escape($row['severity']) . '</td>';
            $html .= '<td>' . self::escape($row['title']) . '</td>';
            $html .= '<td>' . self::escape($row['detail'] === null ? '—' : $row['detail']) . '</td>';
            $html .= '<td>' . self::escape($row['occurred_at']) . '</td>';
            $html .= '</tr>';
        }

        $html .= '</tbody></table>';

        return $html . '<p>' . self::escape(sprintf(
            'Showing the %s most recent matching events.',
            number_format(count($rows))
        )) . '</p>';
    }

    private function filter_html(string $family, int $limit, string $page_slug): string
    {
        $families = [
            SecurityActivityQuery::FAMILY_ALL   => 'All activity',
            SecurityActivityQuery::FAMILY_WAF   => 'Request monitoring',
            SecurityActivityQuery::FAMILY_ABUSE => 'Abuse detection',
            SecurityActivityQuery::FAMILY_SCAN  => 'Scans',
        ];

        $limits = [10, 20, 50];

        $html = '<form method="get" action="">';
        $html .= '<input type="hidden" name="page" value="' . self::escape_attr($page_slug) . '" />';
        $html .= '<p><label>' . self::escape('Show') . ' ';
        $html .= '<select name="kss_activity_family">';

        foreach ($families as $value => $label) {
            $html .= '<option value="' . self::escape_attr($value) . '"'
                . ($family === $value ? ' selected="selected"' : '') . '>'
                . self::escape($label) . '</option>';
        }

        $html .= '</select></label> ';
        $html .= '<label>' . self::escape('Events') . ' ';
        $html .= '<select name="kss_activity_limit">';

        foreach ($limits as $option) {
            $html .= '<option value="' . self::escape_attr((string) $option) . '"'
                . ($limit === $option ? ' selected="selected"' : '') . '>'
                . self::escape((string) $option) . '</option>';
        }

        $html .= '</select></label> ';
        $html .= '<input type="submit" class="button" value="' . self::escape_attr('Filter') . '" /></p>';
        $html .= '</form>';

        return $html;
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
