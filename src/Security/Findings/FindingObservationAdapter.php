<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

/**
 * Finding observation adapter contract (M5.9 foundation).
 *
 * Each evidence source owns one adapter mapping its observation
 * type into a normalized FindingCandidate (or null when the
 * observation is not finding-worthy, e.g. MATCHED integrity
 * outcomes). Adapters are pure: no database, no clock, no HTTP,
 * no filesystem — detector semantics live here, lifecycle lives
 * in the repository, review lives in the service.
 *
 * One source type per adapter, one finding per observation: no
 * adapter merges multiple source types (CROSS_SIGNAL_CORRELATION
 * = DEFERRED), and no adapter emits verdict language.
 */
interface FindingObservationAdapter
{
    /**
     * Map one scanner observation into a finding candidate, or
     * null when the observation carries no reviewable evidence.
     *
     * @param mixed $observation One scanner observation object.
     */
    public function adapt($observation, FindingEvidenceContext $context): ?FindingCandidate;
}
