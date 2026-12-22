<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Duplicate-parameter anomaly matcher (M6.3).
 *
 * Parser-condition strategy over the M6.2 structural duplicate
 * evidence: repeated query keys survive PHP's flattening as
 * explicit shape facts in the context, and this rule reports
 * them — nothing more. Duplicate parameters are routine
 * (tracking pixels, multi-selects, retry artifacts) as often
 * as they are pollution probes, so confidence is LOW,
 * severity is LOW, and HIGH is unreachable by construction:
 * the matcher hardcodes LOW and exposes no path to anything
 * stronger.
 */
final class DuplicateParameterMatcher implements RuleMatcher
{
    /**
     * @return array<int,WafObservation>
     */
    public function matches(
        WafRule $rule,
        RequestContext $context,
        InspectionSurface $surface
    ): array {
        $query = $context->query();

        if (!$query->has_duplicates()) {
            return [];
        }

        return [
            WafObservation::create(
                $rule->rule_id(),
                $rule->revision(),
                $rule->category(),
                $rule->severity(),
                WafRule::CONFIDENCE_LOW,
                RequestSource::GET,
                RequestRepresentation::RAW,
                'duplicate_parameter_conflict',
                $context->request_id()->value(),
                [
                    'duplicate_count'  => $query->duplicate_count(),
                    'parameter_count'  => $query->parameter_count(),
                ]
            ),
        ];
    }
}
