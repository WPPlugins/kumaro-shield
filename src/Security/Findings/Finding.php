<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

/**
 * Durable finding record (M5.9 foundation).
 *
 * Immutable value snapshot of one persisted finding row: stable
 * evidence identity (fingerprint), source coordinates, bounded
 * review wording, lifecycle status, occurrence accounting, review
 * metadata, and run linkage. The auto-increment id is the durable
 * record identity (efficient lookup, stable admin reference);
 * the fingerprint is the deterministic evidence identity
 * (deduplication across scans and runs).
 *
 * Timestamps are UTC Unix seconds (Clock abstraction at the
 * edges; DATETIME only inside the SQL repository). first_seen_at
 * is immutable after creation; last_seen_at advances on
 * distinct-run recurrence. occurrence_count counts distinct scan
 * runs that observed the evidence — never batches, never
 * replays within one run.
 *
 * FINDING != FINAL_VERDICT: no field here, in any state, claims
 * the site is affected, unsafe, or safe.
 */
final class Finding
{
    /**
     * Acknowledgement reason bound (1-500 chars, required): the
     * reason affects operations (it is the durable record of
     * what the reviewer considered), so empty or unbounded
     * reasons are rejected at every entry point.
     */
    public const MAX_REVIEW_REASON_LENGTH = 500;

    /**
     * @var int
     */
    private $id;

    /**
     * @var string
     */
    private $fingerprint;

    /**
     * @var string
     */
    private $source_type;

    /**
     * @var string
     */
    private $source_id;

    /**
     * @var string
     */
    private $relative_path;

    /**
     * @var string|null
     */
    private $zone;

    /**
     * @var string
     */
    private $severity;

    /**
     * @var string
     */
    private $confidence;

    /**
     * @var string
     */
    private $title;

    /**
     * @var string
     */
    private $summary;

    /**
     * @var string
     */
    private $status;

    /**
     * @var int
     */
    private $first_seen_at;

    /**
     * @var int
     */
    private $last_seen_at;

    /**
     * @var int
     */
    private $occurrence_count;

    /**
     * @var int|null
     */
    private $reviewed_at;

    /**
     * @var int|null
     */
    private $reviewed_by;

    /**
     * @var string|null
     */
    private $review_reason;

    /**
     * @var string|null
     */
    private $resolution;

    /**
     * @var FindingMetadata
     */
    private $metadata;

    /**
     * @var string
     */
    private $evidence_version;

    /**
     * @var string|null
     */
    private $first_seen_run_id;

    /**
     * @var string|null
     */
    private $last_seen_run_id;

    /**
     * @var int
     */
    private $created_at;

    /**
     * @var int
     */
    private $updated_at;

    private function __construct()
    {
    }

    /**
     * @throws \InvalidArgumentException On malformed records.
     */
    public static function create(
        int $id,
        string $fingerprint,
        string $source_type,
        string $source_id,
        string $relative_path,
        ?string $zone,
        string $severity,
        string $confidence,
        string $title,
        string $summary,
        string $status,
        int $first_seen_at,
        int $last_seen_at,
        int $occurrence_count,
        ?int $reviewed_at,
        ?int $reviewed_by,
        ?string $review_reason,
        ?string $resolution,
        FindingMetadata $metadata,
        string $evidence_version,
        ?string $first_seen_run_id,
        ?string $last_seen_run_id,
        int $created_at,
        int $updated_at
    ): self {
        if ($id < 1) {
            throw new \InvalidArgumentException('Finding ID must be positive.');
        }

        FindingFingerprint::assert_valid($fingerprint);
        FindingSourceType::assert_valid($source_type);
        FindingCandidate::assert_relative_path($relative_path);
        FindingStatus::assert_valid($status);

        if ($source_id === '' || strlen($source_id) > FindingCandidate::MAX_SOURCE_ID_LENGTH) {
            throw new \InvalidArgumentException('Finding source ID must be bounded.');
        }

        if ($zone !== null && $zone === '') {
            throw new \InvalidArgumentException('Finding zone must be a string or null.');
        }

        if (($severity !== 'high' && $severity !== 'medium' && $severity !== 'low')
            || ($confidence !== 'high' && $confidence !== 'medium' && $confidence !== 'low')) {
            throw new \InvalidArgumentException('Invalid finding severity or confidence.');
        }

        if ($title === '' || $summary === '' || $evidence_version === '') {
            throw new \InvalidArgumentException('Finding title, summary and evidence version must be non-empty.');
        }

        foreach (['first_seen_at' => $first_seen_at, 'last_seen_at' => $last_seen_at] as $name => $value) {
            if ($value < 0) {
                throw new \InvalidArgumentException('Finding timestamps must be non-negative.');
            }
        }

        if ($last_seen_at < $first_seen_at) {
            throw new \InvalidArgumentException('Finding last-seen cannot precede first-seen.');
        }

        if ($occurrence_count < 1) {
            throw new \InvalidArgumentException('Finding occurrence count must be at least one.');
        }

        if ($reviewed_at !== null && $reviewed_at < 0) {
            throw new \InvalidArgumentException('Finding reviewed-at must be a timestamp or null.');
        }

        if ($reviewed_by !== null && $reviewed_by < 1) {
            throw new \InvalidArgumentException('Finding reviewed-by must be a user ID or null.');
        }

        if ($review_reason !== null
            && ($review_reason === ''
                || strlen($review_reason) > self::MAX_REVIEW_REASON_LENGTH)) {
            throw new \InvalidArgumentException('Finding review reason must be bounded or null.');
        }

        if ($resolution !== null
            && ($resolution === '' || strlen($resolution) > FindingResolution::MAX_RESOLUTION_LENGTH)) {
            throw new \InvalidArgumentException('Finding resolution must be bounded or null.');
        }

        if ($resolution !== null && $status !== FindingStatus::RESOLVED) {
            throw new \InvalidArgumentException('Only resolved findings carry a resolution.');
        }

        if ($status === FindingStatus::OPEN && ($reviewed_at !== null || $reviewed_by !== null || $review_reason !== null)) {
            throw new \InvalidArgumentException('Open findings carry no review metadata.');
        }

        foreach (['first_seen_run_id' => $first_seen_run_id, 'last_seen_run_id' => $last_seen_run_id] as $name => $run_id) {
            if ($run_id !== null && $run_id === '') {
                throw new \InvalidArgumentException('Finding run IDs must be strings or null.');
            }
        }

        foreach (['created_at' => $created_at, 'updated_at' => $updated_at] as $name => $value) {
            if ($value < 0) {
                throw new \InvalidArgumentException('Finding row timestamps must be non-negative.');
            }
        }

        $instance = new self();
        $instance->id                = $id;
        $instance->fingerprint       = $fingerprint;
        $instance->source_type       = $source_type;
        $instance->source_id         = $source_id;
        $instance->relative_path     = $relative_path;
        $instance->zone              = $zone;
        $instance->severity          = $severity;
        $instance->confidence        = $confidence;
        $instance->title             = $title;
        $instance->summary           = $summary;
        $instance->status            = $status;
        $instance->first_seen_at     = $first_seen_at;
        $instance->last_seen_at      = $last_seen_at;
        $instance->occurrence_count  = $occurrence_count;
        $instance->reviewed_at       = $reviewed_at;
        $instance->reviewed_by       = $reviewed_by;
        $instance->review_reason     = $review_reason;
        $instance->resolution        = $resolution;
        $instance->metadata          = $metadata;
        $instance->evidence_version  = $evidence_version;
        $instance->first_seen_run_id = $first_seen_run_id;
        $instance->last_seen_run_id  = $last_seen_run_id;
        $instance->created_at        = $created_at;
        $instance->updated_at        = $updated_at;

        return $instance;
    }

    public function id(): int
    {
        return $this->id;
    }

    public function fingerprint(): string
    {
        return $this->fingerprint;
    }

    public function source_type(): string
    {
        return $this->source_type;
    }

    public function source_id(): string
    {
        return $this->source_id;
    }

    public function relative_path(): string
    {
        return $this->relative_path;
    }

    /**
     * @return string|null
     */
    public function zone()
    {
        return $this->zone;
    }

    public function severity(): string
    {
        return $this->severity;
    }

    public function confidence(): string
    {
        return $this->confidence;
    }

    public function title(): string
    {
        return $this->title;
    }

    public function summary(): string
    {
        return $this->summary;
    }

    public function status(): string
    {
        return $this->status;
    }

    public function first_seen_at(): int
    {
        return $this->first_seen_at;
    }

    public function last_seen_at(): int
    {
        return $this->last_seen_at;
    }

    public function occurrence_count(): int
    {
        return $this->occurrence_count;
    }

    /**
     * @return int|null
     */
    public function reviewed_at()
    {
        return $this->reviewed_at;
    }

    /**
     * @return int|null
     */
    public function reviewed_by()
    {
        return $this->reviewed_by;
    }

    /**
     * @return string|null
     */
    public function review_reason()
    {
        return $this->review_reason;
    }

    /**
     * @return string|null
     */
    public function resolution()
    {
        return $this->resolution;
    }

    public function metadata(): FindingMetadata
    {
        return $this->metadata;
    }

    public function evidence_version(): string
    {
        return $this->evidence_version;
    }

    /**
     * @return string|null
     */
    public function first_seen_run_id()
    {
        return $this->first_seen_run_id;
    }

    /**
     * @return string|null
     */
    public function last_seen_run_id()
    {
        return $this->last_seen_run_id;
    }

    public function created_at(): int
    {
        return $this->created_at;
    }

    public function updated_at(): int
    {
        return $this->updated_at;
    }
}
