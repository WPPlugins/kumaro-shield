<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

use Kumaro\Shield\Security\Scanner\Placement\PlacementObservation;

/**
 * Placement-observation finding adapter (M5.9 foundation).
 *
 * Every PlacementObservation maps to one finding, preserving the
 * rule's severity and confidence. Fingerprint identity is
 * (placement, path, rule ID): the rule is the observation
 * subtype, and the reason code travels in metadata (v1 carries
 * one rule with one reason; a future second reason under the
 * same rule re-observes the same finding rather than forking
 * review state). The observation's own bounded metadata merges
 * in after the adapter keys, capped by the metadata bounds.
 */
final class PlacementFindingAdapter implements FindingObservationAdapter
{
    /**
     * @param mixed $observation
     */
    public function adapt($observation, FindingEvidenceContext $context): ?FindingCandidate
    {
        if (!$observation instanceof PlacementObservation) {
            return null;
        }

        $values = [
            'rule_id'     => $observation->rule_id(),
            'reason_code' => $observation->reason_code(),
            'file_kind'   => $observation->file_kind(),
        ];

        foreach ($observation->metadata() as $key => $value) {
            if (isset($values[$key])) {
                continue;
            }

            $values['placement_' . $key] = $value;
        }

        return FindingCandidate::create(
            [
                FindingSourceType::PLACEMENT,
                $observation->relative(),
                $observation->rule_id(),
            ],
            FindingSourceType::PLACEMENT,
            $observation->rule_id(),
            $observation->relative(),
            $observation->zone(),
            $observation->severity(),
            $observation->confidence(),
            $observation->title(),
            $observation->detail(),
            FindingMetadata::create($values),
            $context->evidence_version()
        );
    }
}
