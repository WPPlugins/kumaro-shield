<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Heuristic;

use Kumaro\Shield\Security\Scanner\Filesystem\ScanZone;

/**
 * Immutable deterministic heuristic observation (M5.8 foundation).
 *
 * Bounded evidence that authorized file bytes exhibit a measured
 * unusual characteristic inside a byte window — characteristic
 * evidence, never a finding about intent. The observation
 * answers which heuristic, which revision, what provenance,
 * which severity/confidence, which file, and which window under
 * which resource limits. It deliberately cannot answer what the
 * surrounding code does: no snippet, no context, no content
 * hash, no decoded payload is stored, so credentials, keys, and
 * proprietary source can never leak through evidence.
 */
final class HeuristicObservation
{
    public const MAX_PATH_LENGTH = 4096;
    public const MAX_TEXT_LENGTH = 512;

    /**
     * @var string Root-relative path (bounded, NUL-free).
     */
    private $relative;

    /**
     * @var string ScanZone::*.
     */
    private $zone;

    /**
     * @var string Heuristic ID.
     */
    private $heuristic_id;

    /**
     * @var int Heuristic revision.
     */
    private $heuristic_revision;

    /**
     * @var string HeuristicCategory::*.
     */
    private $category;

    /**
     * @var string HeuristicDefinition::SEVERITY_*.
     */
    private $severity;

    /**
     * @var string HeuristicDefinition::CONFIDENCE_*.
     */
    private $confidence;

    /**
     * @var int Zero-based byte offset where the window starts.
     */
    private $start_offset;

    /**
     * @var int Window length in bytes (>=1).
     */
    private $window_length;

    /**
     * @var string HeuristicProvenance::* (v1: builtin only).
     */
    private $provenance;

    /**
     * @var string Administrator-facing title (review wording, never decisive).
     */
    private $title;

    private function __construct(
        string $relative,
        string $zone,
        string $heuristic_id,
        int $heuristic_revision,
        string $category,
        string $severity,
        string $confidence,
        int $start_offset,
        int $window_length,
        string $provenance,
        string $title
    ) {
        $this->relative           = $relative;
        $this->zone               = $zone;
        $this->heuristic_id       = $heuristic_id;
        $this->heuristic_revision = $heuristic_revision;
        $this->category           = $category;
        $this->severity           = $severity;
        $this->confidence         = $confidence;
        $this->start_offset       = $start_offset;
        $this->window_length      = $window_length;
        $this->provenance         = $provenance;
        $this->title              = $title;
    }

    /**
     * @throws \InvalidArgumentException On malformed observations.
     */
    public static function create(
        string $relative,
        string $zone,
        string $heuristic_id,
        int $heuristic_revision,
        string $category,
        string $severity,
        string $confidence,
        int $start_offset,
        int $window_length,
        string $provenance,
        string $title
    ): self {
        if ($relative === ''
            || strlen($relative) > self::MAX_PATH_LENGTH
            || strpos($relative, "\0") !== false) {
            throw new \InvalidArgumentException('Observation path must be bounded and NUL-free.');
        }

        ScanZone::assert_valid($zone);

        if ($heuristic_id === '' || $heuristic_revision < 1 || $start_offset < 0 || $window_length < 1) {
            throw new \InvalidArgumentException('Observation identity must be bounded.');
        }

        HeuristicCategory::assert_valid($category);

        if ($severity !== HeuristicDefinition::SEVERITY_HIGH
            && $severity !== HeuristicDefinition::SEVERITY_MEDIUM
            && $severity !== HeuristicDefinition::SEVERITY_LOW) {
            throw new \InvalidArgumentException('Invalid observation severity.');
        }

        if ($confidence !== HeuristicDefinition::CONFIDENCE_HIGH
            && $confidence !== HeuristicDefinition::CONFIDENCE_MEDIUM
            && $confidence !== HeuristicDefinition::CONFIDENCE_LOW) {
            throw new \InvalidArgumentException('Invalid observation confidence.');
        }

        if ($provenance !== HeuristicProvenance::KUMARO_BUILTIN) {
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
            $heuristic_id,
            $heuristic_revision,
            $category,
            $severity,
            $confidence,
            $start_offset,
            $window_length,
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

    public function heuristic_id(): string
    {
        return $this->heuristic_id;
    }

    public function heuristic_revision(): int
    {
        return $this->heuristic_revision;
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

    public function start_offset(): int
    {
        return $this->start_offset;
    }

    public function window_length(): int
    {
        return $this->window_length;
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
     * Dedup identity: one heuristic yields one observation per
     * file (first window wins) — window deliberately excluded so
     * replays and multi-occurrences collapse.
     */
    public function dedup_key(): string
    {
        return $this->relative . "\0" . $this->heuristic_id . "\0" . $this->heuristic_revision;
    }
}
