<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

use Kumaro\Shield\Security\Scanner\Integrity\CoreIntegrityObservation;

/**
 * Core-integrity finding adapter (M5.9 foundation).
 *
 * Only anomaly states become findings: MATCHED carries no
 * reviewable evidence and maps to null. Coverage/trust states
 * never become findings — NO_TRUSTED_REFERENCE and
 * NOT_REFERENCE_COVERED exist on the aggregate result, not on
 * observations, so there is nothing to map by construction.
 *
 * Fingerprint identity is (core_integrity, path, observation
 * type): observed digests are NOT identity (a file edited twice
 * is the same ongoing evidence condition; latest digests travel
 * in metadata), and the core reference version is NOT identity
 * either (a persistent anomaly across a WordPress update stays
 * one finding; the current reference travels in
 * evidence_version, e.g. `core:6.8.2:en_US`).
 *
 * Integrity observations carry no severity/confidence, so the
 * adapter assigns a fixed documented mapping: severity answers
 * potential impact of the condition, confidence answers evidence
 * strength FOR THE DESCRIBED CHARACTERISTIC (a checksum
 * mismatch deterministically proves difference-from-reference,
 * hence medium; everything else is consistent with legitimate
 * administration or scan limits, hence low). Nothing here
 * claims the file is harmful.
 */
final class CoreIntegrityFindingAdapter implements FindingObservationAdapter
{
    /**
     * @param mixed $observation
     */
    public function adapt($observation, FindingEvidenceContext $context): ?FindingCandidate
    {
        if (!$observation instanceof CoreIntegrityObservation) {
            return null;
        }

        $type = $observation->type();

        if ($type === CoreIntegrityObservation::MATCHED) {
            return null;
        }

        $shaping = self::shape_for($type);

        if ($shaping === null) {
            return null;
        }

        list($severity, $confidence, $title, $summary) = $shaping;

        $metadata_values = [
            'observation_type' => $type,
            'reference'        => $context->evidence_version(),
            'provenance'       => $observation->provenance(),
        ];

        if ($observation->expected() !== null) {
            $metadata_values['expected_digest'] = $observation->expected();
        }

        if ($observation->observed() !== null) {
            $metadata_values['observed_digest'] = $observation->observed();
        }

        return FindingCandidate::create(
            [
                FindingSourceType::CORE_INTEGRITY,
                $observation->relative(),
                $type,
            ],
            FindingSourceType::CORE_INTEGRITY,
            $type,
            $observation->relative(),
            null,
            $severity,
            $confidence,
            $title,
            $summary,
            FindingMetadata::create($metadata_values),
            $context->evidence_version()
        );
    }

    /**
     * Fixed severity/confidence/wording per anomaly state.
     *
     * @return array{0:string,1:string,2:string,3:string}|null
     */
    private static function shape_for(string $type): ?array
    {
        if ($type === CoreIntegrityObservation::CHECKSUM_MISMATCH) {
            return [
                'high',
                'medium',
                'Core file differs from reference copy',
                'The file content differs from the reference copy and should be reviewed.',
            ];
        }

        if ($type === CoreIntegrityObservation::EXPECTED_FILE_MISSING
            || $type === CoreIntegrityObservation::EXPECTED_FILE_TYPE_CHANGED
            || $type === CoreIntegrityObservation::UNSAFE_TARGET) {
            return [
                'high',
                'low',
                'Core file expected state not met',
                'A file expected by the reference copy is missing, changed kind, or cannot be verified, and should be reviewed.',
            ];
        }

        if ($type === CoreIntegrityObservation::EXTRA_IN_CORE_MANAGED_AREA) {
            return [
                'medium',
                'low',
                'Unexpected file in core-managed area',
                'A file with no reference entry was found in a core-managed area and should be reviewed.',
            ];
        }

        if ($type === CoreIntegrityObservation::UNREADABLE_FILE
            || $type === CoreIntegrityObservation::UNSTABLE_FILE
            || $type === CoreIntegrityObservation::HASH_FAILED
            || $type === CoreIntegrityObservation::FILE_TOO_LARGE) {
            return [
                'low',
                'low',
                'Core file could not be verified',
                'A core file could not be examined during the scan and should be reviewed.',
            ];
        }

        return null;
    }
}
