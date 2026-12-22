<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Deterministic bounded rule evaluator (M6.3 foundation).
 *
 * Runs every registry entry against one request context plus
 * its ephemeral surface and folds matches into a bounded
 * result. Determinism is explicit, not incidental: matches are
 * deduplicated by (rule, revision, target, evidence) with
 * first-in-registry-order winning, then ordered by byte-wise
 * key sort, so identical inputs always yield identical
 * observations in identical order regardless of PHP array
 * insertion quirks. Global volume stops at
 * MAX_OBSERVATIONS_PER_REQUEST with truncated=true; nothing is
 * buffered invisibly past the cap.
 *
 * Failure semantics: one throwing matcher degrades that rule
 * to a counted failure with a bounded ID — it never aborts
 * sibling rules, never throws past the evaluator, and never
 * lets the result claim full evaluation. No WordPress calls,
 * no I/O, no events, no hooks, no decisions, no blocks.
 */
final class WafEvaluator
{
    private function __construct()
    {
    }

    public static function evaluate(
        RequestContext $context,
        InspectionSurface $surface,
        WafRuleRegistry $registry
    ): WafEvaluationResult {
        $collected  = [];
        $failures   = 0;
        $failed_ids = [];
        $evaluated  = 0;
        $truncated  = false;

        foreach ($registry->entries() as $entry) {
            $evaluated++;

            try {
                $found = $entry['matcher']->matches($entry['rule'], $context, $surface);
            } catch (\Throwable $failure) {
                unset($failure);

                $failures++;

                if (count($failed_ids) < FirewallBounds::MAX_FAILED_RULE_IDS) {
                    $failed_ids[] = $entry['rule']->rule_id();
                }

                continue;
            }

            if (count($found) > FirewallBounds::MAX_OBSERVATIONS_PER_RULE) {
                // A matcher ignoring its own bound cannot grow the
                // result: slice here and mark the loss.
                $found     = array_slice($found, 0, FirewallBounds::MAX_OBSERVATIONS_PER_RULE);
                $truncated = true;
            }

            foreach ($found as $observation) {
                $key = $observation->dedup_key();

                if (isset($collected[$key])) {
                    continue;
                }

                if (count($collected) >= FirewallBounds::MAX_OBSERVATIONS_PER_REQUEST) {
                    // At cap: drop, do not store, do not grow.
                    // Every rule still runs, so rules_evaluated
                    // stays honest while memory stays bounded.
                    $truncated = true;

                    continue;
                }

                $collected[$key] = $observation;
            }
        }

        $keys = array_keys($collected);
        sort($keys, SORT_STRING);

        $ordered = [];

        foreach ($keys as $key) {
            $ordered[] = $collected[$key];
        }

        $complete = $context->completeness()->is_complete()
            && $surface->completeness()->is_complete()
            && $failures === 0
            && !$truncated;

        $reasons = array_merge(
            $context->completeness()->reasons(),
            $surface->completeness()->reasons()
        );

        return new WafEvaluationResult(
            $context->request_id()->value(),
            $ordered,
            $truncated,
            $complete,
            array_values(array_unique($reasons)),
            $evaluated,
            $failures,
            $failed_ids
        );
    }
}
