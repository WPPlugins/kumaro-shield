<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Bounded raw-query structural parser (M6.2).
 *
 * Parses at most MAX_QUERY_BYTES and MAX_PARAMETER_COUNT pairs,
 * recording key names and duplicate evidence. Values are never
 * retained — not even truncated — so query secrets cannot persist.
 * Over-limit input stops boundedly and reports through the
 * returned completeness object; over-budget is incomplete, never
 * malicious and never fully inspected.
 */
final class QueryParser
{
    private function __construct()
    {
    }

    /**
     * @param mixed $raw Untrusted raw query string.
     * @return array{structure:QueryStructure,completeness:InspectionCompleteness}
     */
    public static function parse_with_completeness($raw, InspectionBudget $budget): array
    {
        $completeness = InspectionCompleteness::complete();

        if ($raw === null || $raw === '') {
            return ['structure' => QueryStructure::absent(), 'completeness' => $completeness];
        }

        if (!is_string($raw)) {
            return [
                'structure'    => new QueryStructure(true, 0, 0, [], false, false, 0, [], false),
                'completeness' => $completeness->and_reason(InspectionCompleteness::INCOMPLETE_INVALID_ENCODING),
            ];
        }

        $raw_length = strlen($raw);
        $query      = $raw;

        if ($raw_length > $budget->max_query_bytes()) {
            $query        = substr($raw, 0, $budget->max_query_bytes());
            $completeness = $completeness->and_reason(InspectionCompleteness::INCOMPLETE_QUERY_LIMIT);
        }

        $pairs = $query === '' ? [] : explode('&', $query);

        $keys           = [];
        $seen           = [];
        $duplicate_keys = [];
        $duplicates     = 0;
        $count          = 0;

        foreach ($pairs as $pair) {
            if ($count >= $budget->max_parameter_count()) {
                $completeness = $completeness->and_reason(InspectionCompleteness::INCOMPLETE_PARAMETER_LIMIT);
                break;
            }

            $count++;

            $equals = strpos($pair, '=');
            $key    = $equals === false ? $pair : substr($pair, 0, $equals);

            $decoded = rawurldecode($key);

            if (strlen($decoded) > FirewallBounds::MAX_PARAMETER_KEY_BYTES) {
                $decoded = substr($decoded, 0, FirewallBounds::MAX_PARAMETER_KEY_BYTES);
            }

            if (count($keys) < FirewallBounds::MAX_KEYS_RECORDED) {
                $keys[] = $decoded;
            }

            if (isset($seen[$decoded])) {
                $duplicates++;
                $seen[$decoded]++;

                if ($seen[$decoded] === 2 && count($duplicate_keys) < FirewallBounds::MAX_DUPLICATE_KEYS_RECORDED) {
                    $duplicate_keys[] = $decoded;
                }
            } else {
                $seen[$decoded] = 1;
            }
        }

        $structure = new QueryStructure(
            true,
            $raw_length,
            $count,
            $keys,
            $count > FirewallBounds::MAX_KEYS_RECORDED,
            $duplicates > 0,
            $duplicates,
            $duplicate_keys,
            true
        );

        return ['structure' => $structure, 'completeness' => $completeness];
    }

    /**
     * @param mixed $raw Untrusted raw query string.
     */
    public static function parse($raw, InspectionBudget $budget): QueryStructure
    {
        $result = self::parse_with_completeness($raw, $budget);

        return $result['structure'];
    }
}
