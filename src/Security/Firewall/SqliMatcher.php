<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Compound SQL-operator-sequence evidence matcher (M6.3).
 *
 * Token-sequence strategy with mandatory compounds: bare SQL
 * words (SELECT, UNION, DROP, WHERE, OR, AND) are discussion
 * vocabulary, not evidence, so a firing requires at least two
 * of three signal groups — quote/boundary characters, SQL
 * keyword tokens, comment/termination structures — in one
 * bounded value. Three narrow arms cover classic injection
 * (`' OR … --`), UNION retrieval, and stacked statements;
 * administrative SQL discussion without quotes or comments
 * matches nothing. Confidence tops out at MEDIUM: without a
 * live query plan the engine cannot prove executability.
 */
final class SqliMatcher implements RuleMatcher
{
    /**
     * @var array<int,string>
     */
    private static $keywords = [
        'union', 'select', 'insert', 'update', 'delete', 'drop',
        'where', 'or', 'and', 'order', 'group', 'having', 'like',
        'by', 'from', 'into', 'outfile', 'dumpfile', 'load_file',
        'benchmark', 'sleep', 'join', 'exec', 'execute', 'table',
    ];

    /**
     * @return array<int,WafObservation>
     */
    public function matches(
        WafRule $rule,
        RequestContext $context,
        InspectionSurface $surface
    ): array {
        $found = [];

        foreach ([RequestSource::GET, RequestSource::POST_FORM, RequestSource::JSON] as $source) {
            foreach ($surface->values_for($source, RequestRepresentation::RAW) as $value) {
                $signals = self::signal_count($value->text());

                if ($signals < 2) {
                    continue;
                }

                $found[] = WafObservation::create(
                    $rule->rule_id(),
                    $rule->revision(),
                    $rule->category(),
                    $rule->severity(),
                    WafRule::CONFIDENCE_MEDIUM,
                    $source,
                    RequestRepresentation::RAW,
                    'sql_operator_sequence',
                    $context->request_id()->value(),
                    [
                        'signals'      => $signals,
                        'value_length' => strlen($value->text()),
                        'truncated'    => $value->truncated(),
                    ]
                );

                if (count($found) >= FirewallBounds::MAX_OBSERVATIONS_PER_RULE) {
                    return $found;
                }
            }
        }

        return $found;
    }

    /**
     * Count fulfilled signal groups (0-3): quotes, keywords,
     * comments/terminators. Two or more is compound evidence.
     */
    private static function signal_count(string $text): int
    {
        $lower  = MatcherText::lower($text);
        $tokens = MatcherText::tokens($lower);

        $has_quote = MatcherText::contains($lower, "'")
            || MatcherText::contains($lower, '"')
            || MatcherText::contains($lower, '`');

        $has_keyword = MatcherText::has_token($tokens, self::$keywords);

        $has_comment = MatcherText::contains($lower, '--')
            || MatcherText::contains($lower, '#')
            || MatcherText::contains($lower, '/*');

        $has_union_select = MatcherText::has_token($tokens, ['union'])
            && MatcherText::has_token($tokens, ['select']);

        $has_stacked = MatcherText::contains($lower, ';') && $has_keyword;

        $count = 0;

        if ($has_quote && $has_keyword) {
            $count++;
        }

        if ($has_comment && ($has_keyword || $has_quote)) {
            $count++;
        }

        if ($has_union_select || $has_stacked) {
            $count++;
        }

        return $count;
    }
}
