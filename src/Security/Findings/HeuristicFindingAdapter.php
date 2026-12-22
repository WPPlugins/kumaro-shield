<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

use Kumaro\Shield\Security\Scanner\Heuristic\HeuristicObservation;

/**
 * Heuristic-observation finding adapter (M5.9 foundation).
 *
 * Every HeuristicObservation maps to one finding, preserving the
 * detector's own severity and (syntax-blind, LOW-or-MEDIUM)
 * confidence without any boost. Fingerprint identity is
 * (heuristic, path, heuristic ID, revision) — window
 * start/length are NOT identity (re-measurement of the same
 * characteristic after nearby edits is the same evidence); the
 * first window travels in metadata instead.
 *
 * HEURISTIC_SIGNAL != MALWARE is preserved end to end: the
 * summary describes a measured characteristic, never a finding
 * about intent.
 */
final class HeuristicFindingAdapter implements FindingObservationAdapter
{
    /**
     * @param mixed $observation
     */
    public function adapt($observation, FindingEvidenceContext $context): ?FindingCandidate
    {
        if (!$observation instanceof HeuristicObservation) {
            return null;
        }

        $metadata = FindingMetadata::create([
            'heuristic_id'       => $observation->heuristic_id(),
            'heuristic_revision' => $observation->heuristic_revision(),
            'heuristic_category' => $observation->category(),
            'heuristic_set'      => $context->evidence_version(),
            'window_start'       => $observation->start_offset(),
            'window_length'      => $observation->window_length(),
            'provenance'         => $observation->provenance(),
        ]);

        return FindingCandidate::create(
            [
                FindingSourceType::HEURISTIC,
                $observation->relative(),
                $observation->heuristic_id(),
                (string) $observation->heuristic_revision(),
            ],
            FindingSourceType::HEURISTIC,
            $observation->heuristic_id(),
            $observation->relative(),
            $observation->zone(),
            $observation->severity(),
            $observation->confidence(),
            $observation->title(),
            'A file characteristic associated with ' . $observation->category()
                . ' was measured in this file and should be reviewed.',
            $metadata,
            $context->evidence_version()
        );
    }
}
