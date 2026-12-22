<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Review;

use Kumaro\Shield\Security\Hardening\Journal\HardeningJournalId;
use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryClassification;
use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryEligibility;
use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryExplanation;
use Kumaro\Shield\Support\Identifier;

/**
 * Immutable governance resolution (M4.6 foundation).
 *
 * A durable administrative disposition over one incomplete
 * journal entry: which analysis was reviewed (classification,
 * eligibility, explanation, fingerprint snapshot), which
 * bounded disposition was chosen, and when. Governance
 * metadata only — it never authorizes mutation, never alters
 * the M4.4 journal lifecycle, never changes M4.5 eligibility,
 * and carries no notes, instructions, or executable content.
 */
final class HardeningRecoveryResolution
{
    /**
     * @var string
     */
    private $resolution_id;

    /**
     * @var string
     */
    private $journal_id;

    /**
     * @var string
     */
    private $control_id;

    /**
     * @var HardeningRecoveryDisposition
     */
    private $disposition;

    /**
     * @var HardeningRecoveryClassification Snapshot of the reviewed analysis.
     */
    private $analysis_classification;

    /**
     * @var HardeningRecoveryEligibility Snapshot of the reviewed analysis.
     */
    private $analysis_eligibility;

    /**
     * @var HardeningRecoveryExplanation Snapshot of the reviewed analysis.
     */
    private $analysis_explanation;

    /**
     * @var string Fingerprint of the reviewed analysis.
     */
    private $analysis_fingerprint;

    /**
     * @var \DateTimeImmutable UTC review instant.
     */
    private $reviewed_at;

    /**
     * @var \DateTimeImmutable UTC persistence instant.
     */
    private $created_at;

    private function __construct(
        string $resolution_id,
        string $journal_id,
        string $control_id,
        HardeningRecoveryDisposition $disposition,
        HardeningRecoveryClassification $analysis_classification,
        HardeningRecoveryEligibility $analysis_eligibility,
        HardeningRecoveryExplanation $analysis_explanation,
        string $analysis_fingerprint,
        \DateTimeImmutable $reviewed_at,
        \DateTimeImmutable $created_at
    ) {
        $this->resolution_id           = $resolution_id;
        $this->journal_id              = $journal_id;
        $this->control_id              = $control_id;
        $this->disposition             = $disposition;
        $this->analysis_classification = $analysis_classification;
        $this->analysis_eligibility    = $analysis_eligibility;
        $this->analysis_explanation    = $analysis_explanation;
        $this->analysis_fingerprint    = $analysis_fingerprint;
        $this->reviewed_at             = $reviewed_at;
        $this->created_at              = $created_at;
    }

    /**
     * @throws \InvalidArgumentException When any field is malformed.
     */
    public static function create(
        string $resolution_id,
        string $journal_id,
        string $control_id,
        HardeningRecoveryDisposition $disposition,
        HardeningRecoveryClassification $analysis_classification,
        HardeningRecoveryEligibility $analysis_eligibility,
        HardeningRecoveryExplanation $analysis_explanation,
        string $analysis_fingerprint,
        \DateTimeImmutable $reviewed_at,
        \DateTimeImmutable $created_at
    ): self {
        HardeningRecoveryResolutionId::assert_valid($resolution_id);
        HardeningJournalId::assert_valid($journal_id);
        Identifier::assert_valid($control_id, 'recovery resolution control identifier');
        HardeningRecoveryAnalysisFingerprint::assert_valid($analysis_fingerprint);

        return new self(
            $resolution_id,
            $journal_id,
            $control_id,
            $disposition,
            $analysis_classification,
            $analysis_eligibility,
            $analysis_explanation,
            $analysis_fingerprint,
            $reviewed_at->setTimezone(new \DateTimeZone('UTC')),
            $created_at->setTimezone(new \DateTimeZone('UTC'))
        );
    }

    public function resolution_id(): string
    {
        return $this->resolution_id;
    }

    public function journal_id(): string
    {
        return $this->journal_id;
    }

    public function control_id(): string
    {
        return $this->control_id;
    }

    public function disposition(): HardeningRecoveryDisposition
    {
        return $this->disposition;
    }

    public function analysis_classification(): HardeningRecoveryClassification
    {
        return $this->analysis_classification;
    }

    public function analysis_eligibility(): HardeningRecoveryEligibility
    {
        return $this->analysis_eligibility;
    }

    public function analysis_explanation(): HardeningRecoveryExplanation
    {
        return $this->analysis_explanation;
    }

    public function analysis_fingerprint(): string
    {
        return $this->analysis_fingerprint;
    }

    public function reviewed_at(): \DateTimeImmutable
    {
        return $this->reviewed_at;
    }

    public function created_at(): \DateTimeImmutable
    {
        return $this->created_at;
    }

    /**
     * Whether two records carry the same governance decision:
     * same journal, control, disposition, reviewed-analysis
     * snapshot, and fingerprint. Identity and timestamps are
     * excluded so an identical retry is recognizable.
     */
    public function same_decision(HardeningRecoveryResolution $other): bool
    {
        return $this->journal_id === $other->journal_id
            && $this->control_id === $other->control_id
            && $this->disposition->equals($other->disposition)
            && $this->analysis_classification->equals($other->analysis_classification)
            && $this->analysis_eligibility->equals($other->analysis_eligibility)
            && $this->analysis_explanation->equals($other->analysis_explanation)
            && $this->analysis_fingerprint === $other->analysis_fingerprint;
    }
}
