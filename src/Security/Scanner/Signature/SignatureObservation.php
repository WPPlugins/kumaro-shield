<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Signature;

use Kumaro\Shield\Security\Scanner\Filesystem\ScanZone;

/**
 * Immutable deterministic signature observation (M5.7 foundation).
 *
 * Bounded evidence that authorized file bytes matched a defined
 * pattern at a byte offset — threat evidence, never a verdict.
 * The observation answers which signature, which revision, what
 * provenance, which severity/confidence, which file, and which
 * offset under which resource limits. It deliberately cannot
 * answer what the surrounding code does: no snippet, no context,
 * no content hash is stored, so credentials, keys, and
 * proprietary source can never leak through evidence.
 */
final class SignatureObservation
{
    public const MAX_PATH_LENGTH  = 4096;
    public const MAX_TEXT_LENGTH  = 512;

    /**
     * @var string Root-relative path (bounded, NUL-free).
     */
    private $relative;

    /**
     * @var string ScanZone::*.
     */
    private $zone;

    /**
     * @var string Signature ID.
     */
    private $signature_id;

    /**
     * @var int Signature revision.
     */
    private $signature_revision;

    /**
     * @var string SignatureCategory::*.
     */
    private $category;

    /**
     * @var string SignatureDefinition::SEVERITY_*.
     */
    private $severity;

    /**
     * @var string SignatureDefinition::CONFIDENCE_*.
     */
    private $confidence;

    /**
     * @var int Zero-based byte offset of the first match.
     */
    private $offset;

    /**
     * @var string SignatureProvenance::* (v1: builtin only).
     */
    private $provenance;

    /**
     * @var string Administrator-facing title (review wording, never verdict).
     */
    private $title;

    private function __construct(
        string $relative,
        string $zone,
        string $signature_id,
        int $signature_revision,
        string $category,
        string $severity,
        string $confidence,
        int $offset,
        string $provenance,
        string $title
    ) {
        $this->relative           = $relative;
        $this->zone               = $zone;
        $this->signature_id       = $signature_id;
        $this->signature_revision = $signature_revision;
        $this->category           = $category;
        $this->severity           = $severity;
        $this->confidence         = $confidence;
        $this->offset             = $offset;
        $this->provenance         = $provenance;
        $this->title              = $title;
    }

    /**
     * @throws \InvalidArgumentException On malformed observations.
     */
    public static function create(
        string $relative,
        string $zone,
        string $signature_id,
        int $signature_revision,
        string $category,
        string $severity,
        string $confidence,
        int $offset,
        string $provenance,
        string $title
    ): self {
        if ($relative === ''
            || strlen($relative) > self::MAX_PATH_LENGTH
            || strpos($relative, "\0") !== false) {
            throw new \InvalidArgumentException('Observation path must be bounded and NUL-free.');
        }

        ScanZone::assert_valid($zone);

        if ($signature_id === '' || $signature_revision < 1 || $offset < 0) {
            throw new \InvalidArgumentException('Observation identity must be bounded.');
        }

        SignatureCategory::assert_valid($category);

        if ($severity !== SignatureDefinition::SEVERITY_HIGH
            && $severity !== SignatureDefinition::SEVERITY_MEDIUM
            && $severity !== SignatureDefinition::SEVERITY_LOW) {
            throw new \InvalidArgumentException('Invalid observation severity.');
        }

        if ($confidence !== SignatureDefinition::CONFIDENCE_HIGH
            && $confidence !== SignatureDefinition::CONFIDENCE_MEDIUM
            && $confidence !== SignatureDefinition::CONFIDENCE_LOW) {
            throw new \InvalidArgumentException('Invalid observation confidence.');
        }

        if ($provenance !== SignatureProvenance::KUMARO_BUILTIN) {
            throw new \InvalidArgumentException('Only builtin provenance is admitted in v1.');
        }

        if ($title === ''
            || strlen($title) > self::MAX_TEXT_LENGTH
            || strpos($title, "\0") !== false) {
            throw new \InvalidArgumentException('Observation title must be bounded human wording.');
        }

        return new self(
            $relative,
            $zone,
            $signature_id,
            $signature_revision,
            $category,
            $severity,
            $confidence,
            $offset,
            $provenance,
            $title
        );
    }

    public function relative(): string
    {
        return $this->relative;
    }

    public function zone(): string
    {
        return $this->zone;
    }

    public function signature_id(): string
    {
        return $this->signature_id;
    }

    public function signature_revision(): int
    {
        return $this->signature_revision;
    }

    public function category(): string
    {
        return $this->category;
    }

    public function severity(): string
    {
        return $this->severity;
    }

    public function confidence(): string
    {
        return $this->confidence;
    }

    public function offset(): int
    {
        return $this->offset;
    }

    public function provenance(): string
    {
        return $this->provenance;
    }

    public function title(): string
    {
        return $this->title;
    }

    /**
     * Dedup identity: one signature yields one observation per
     * file (first offset wins) — offset deliberately excluded so
     * replays and multi-occurrences collapse.
     */
    public function dedup_key(): string
    {
        return $this->relative . "\0" . $this->signature_id . "\0" . $this->signature_revision;
    }
}
