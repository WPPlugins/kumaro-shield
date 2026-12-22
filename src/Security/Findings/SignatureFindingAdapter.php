<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

use Kumaro\Shield\Security\Scanner\Signature\SignatureObservation;

/**
 * Signature-observation finding adapter (M5.9 foundation).
 *
 * Every SignatureObservation maps to one finding: the detector
 * already fired on an exact byte pattern, so there is no
 * non-finding outcome here. Fingerprint identity is
 * (signature, path, signature ID, revision) — byte offsets are
 * deliberately NOT identity (a minor edit shifting a match is
 * materially the same evidence); the first offset travels in
 * metadata instead. Detector revision changes fork the
 * fingerprint, so old acknowledgements never cover new
 * detector semantics.
 */
final class SignatureFindingAdapter implements FindingObservationAdapter
{
    /**
     * @param mixed $observation
     */
    public function adapt($observation, FindingEvidenceContext $context): ?FindingCandidate
    {
        if (!$observation instanceof SignatureObservation) {
            return null;
        }

        $metadata = FindingMetadata::create([
            'signature_id'       => $observation->signature_id(),
            'signature_revision' => $observation->signature_revision(),
            'signature_category' => $observation->category(),
            'signature_set'      => $context->evidence_version(),
            'first_offset'       => $observation->offset(),
            'provenance'         => $observation->provenance(),
        ]);

        return FindingCandidate::create(
            [
                FindingSourceType::SIGNATURE,
                $observation->relative(),
                $observation->signature_id(),
                (string) $observation->signature_revision(),
            ],
            FindingSourceType::SIGNATURE,
            $observation->signature_id(),
            $observation->relative(),
            $observation->zone(),
            $observation->severity(),
            $observation->confidence(),
            $observation->title(),
            'A byte pattern associated with ' . $observation->category()
                . ' was observed in this file and should be reviewed.',
            $metadata,
            $context->evidence_version()
        );
    }
}
