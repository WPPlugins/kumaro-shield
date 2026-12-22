<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

use Kumaro\Shield\Security\Scanner\Integrity\ComponentIntegrityObservation;

/**
 * Component-integrity finding adapter (M5.9 foundation).
 *
 * Mirrors the core adapter: only anomaly states become findings
 * (MATCHED maps to null; the aggregate-level
 * NO_TRUSTED_REFERENCE trust state is not an observation and
 * never becomes a finding). The component coordinates
 * (type/slug/version) come from the evidence context supplied
 * by the orchestration layer — observations are component-
 * relative and carry no identity of their own.
 *
 * Fingerprint identity is (component_integrity, component type,
 * slug, component-relative path, observation type): digests and
 * the component version are NOT identity (an anomaly persisting
 * across a component update stays one finding; the current
 * reference travels in evidence_version and metadata).
 * Severity/confidence follow the same fixed documented mapping
 * as core anomalies.
 */
final class ComponentIntegrityFindingAdapter implements FindingObservationAdapter
{
    /**
     * @param mixed $observation
     */
    public function adapt($observation, FindingEvidenceContext $context): ?FindingCandidate
    {
        if (!$observation instanceof ComponentIntegrityObservation) {
            return null;
        }

        $type = $observation->type();

        if ($type === ComponentIntegrityObservation::MATCHED) {
            return null;
        }

        $shaping = self::shape_for($type);

        if ($shaping === null) {
            return null;
        }

        list($severity, $confidence, $title, $summary) = $shaping;

        $component_type    = $context->component_type();
        $component_slug    = $context->component_slug();
        $component_version = $context->component_version();

        if ($component_type === null || $component_slug === null) {
            throw new \InvalidArgumentException('Component findings require component type and slug context.');
        }

        $metadata_values = [
            'observation_type' => $type,
            'component_type'   => $component_type,
            'component_slug'   => $component_slug,
            'reference'        => $context->evidence_version(),
            'provenance'       => $observation->provenance(),
        ];

        if ($component_version !== null) {
            $metadata_values['component_version'] = $component_version;
        }

        if ($observation->algorithm() !== null) {
            $metadata_values['digest_algorithm'] = $observation->algorithm();
        }

        if ($observation->observed() !== null) {
            $metadata_values['observed_digest'] = $observation->observed();
        }

        $accepted = $observation->expected();

        $metadata_values['accepted_digest_count'] = count($accepted['md5']) + count($accepted['sha256']);

        return FindingCandidate::create(
            [
                FindingSourceType::COMPONENT_INTEGRITY,
                $component_type,
                $component_slug,
                $observation->relative(),
                $type,
            ],
            FindingSourceType::COMPONENT_INTEGRITY,
            $component_slug . ':' . $type,
            $component_slug . '/' . $observation->relative(),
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
     * @return array{0:string,1:string,2:string,3:string}|null
     */
    private static function shape_for(string $type): ?array
    {
        if ($type === ComponentIntegrityObservation::CHECKSUM_MISMATCH) {
            return [
                'high',
                'medium',
                'Component file differs from reference copy',
                'The file content differs from the reference copy and should be reviewed.',
            ];
        }

        if ($type === ComponentIntegrityObservation::EXPECTED_COMPONENT_FILE_MISSING
            || $type === ComponentIntegrityObservation::EXPECTED_COMPONENT_FILE_TYPE_CHANGED
            || $type === ComponentIntegrityObservation::UNSAFE_TARGET) {
            return [
                'high',
                'low',
                'Component file expected state not met',
                'A file expected by the reference copy is missing, changed kind, or cannot be verified, and should be reviewed.',
            ];
        }

        if ($type === ComponentIntegrityObservation::EXTRA_COMPONENT_FILE) {
            return [
                'medium',
                'low',
                'Unexpected file in component area',
                'A file with no reference entry was found in the component area and should be reviewed.',
            ];
        }

        if ($type === ComponentIntegrityObservation::UNREADABLE_FILE
            || $type === ComponentIntegrityObservation::UNSTABLE_FILE
            || $type === ComponentIntegrityObservation::HASH_FAILED
            || $type === ComponentIntegrityObservation::FILE_TOO_LARGE) {
            return [
                'low',
                'low',
                'Component file could not be verified',
                'A component file could not be examined during the scan and should be reviewed.',
            ];
        }

        return null;
    }
}
