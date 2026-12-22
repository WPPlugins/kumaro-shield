<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Single-rule evidence matcher contract (M6.3 foundation).
 *
 * A matcher is a pure bounded classifier: given one rule
 * definition, the request context (shapes, flags, metadata),
 * and the ephemeral inspection surface (values), it returns
 * zero or more observations. Matchers never block, never
 * mutate, never read superglobals/streams/files/network, never
 * call WordPress, and never decode again — representations
 * arrive precomputed. Output is advisory; per-rule volume is
 * capped by the evaluator.
 */
interface RuleMatcher
{
    /**
     * @return array<int,WafObservation>
     */
    public function matches(
        WafRule $rule,
        RequestContext $context,
        InspectionSurface $surface
    ): array;
}
