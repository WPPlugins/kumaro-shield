<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Placement;

/**
 * Bounded placement aggregate (M5.6 foundation).
 *
 * Counts what was examined and what fired — never a site-wide
 * safety verdict. Headline state() is honest about coverage
 * first: a PARTIAL upstream inventory can never headline as
 * findings-free, and zero observations over a completed scope
 * headline as exactly that (never settled, never reassuring,
 * never an absence-of-threats claim). Counts per rule stay
 * factual and never stand in for a verdict.
 */
final class PlacementResult
{
    public const COVERAGE_COMPLETE   = 'complete';
    public const COVERAGE_INCOMPLETE = 'incomplete';

    public const STATE_NO_FINDINGS_IN_COMPLETED_SCOPE = 'no_findings_in_completed_scope';
    public const STATE_FINDINGS_PRESENT               = 'findings_present';
    public const STATE_INCOMPLETE                     = 'incomplete';
    public const STATE_FAILED                         = 'failed';

    /**
     * @var PlacementObservation[]
     */
    private $observations;

    /**
     * @var int Entries consumed (examined, whether or not they fired).
     */
    private $files_examined;

    /**
     * @var int Rules evaluated per entry.
     */
    private $rules_evaluated;

    /**
     * @var bool Observation cap reached (list truncated, flags honest).
     */
    private $truncated;

    /**
     * @var string COVERAGE_*.
     */
    private $coverage;

    /**
     * @var bool A rule failed mid-session (fail-closed headline).
     */
    private $failed;

    /**
     * @var array<string,int> Rule ID => total firing count
     *   (includes observations dropped by the storage cap — the
     *   count stays truthful past truncation while the list stays
     *   bounded).
     */
    private $counts;

    /**
     * @param array<array-key,mixed> $observations
     * @param array<array-key,mixed> $counts
     *
     * @throws \InvalidArgumentException On malformed results.
     */
    public function __construct(
        array $observations,
        int $files_examined,
        int $rules_evaluated,
        bool $truncated,
        string $coverage,
        bool $failed,
        array $counts
    ) {
        if ($coverage !== self::COVERAGE_COMPLETE && $coverage !== self::COVERAGE_INCOMPLETE) {
            throw new \InvalidArgumentException('Invalid placement coverage.');
        }

        if ($files_examined < 0 || $rules_evaluated < 0) {
            throw new \InvalidArgumentException('Placement counters must be non-negative.');
        }

        $clean_observations = [];

        foreach ($observations as $observation) {
            if (!$observation instanceof PlacementObservation) {
                throw new \InvalidArgumentException('Placement observations must be placement observations.');
            }

            $clean_observations[] = $observation;
        }

        $clean_counts = [];

        foreach ($counts as $rule_id => $count) {
            if (!is_string($rule_id) || $rule_id === '' || !is_int($count) || $count < 0) {
                throw new \InvalidArgumentException('Placement counts must map rule IDs to non-negative integers.');
            }

            $clean_counts[$rule_id] = $count;
        }

        $this->observations    = $clean_observations;
        $this->files_examined  = $files_examined;
        $this->rules_evaluated = $rules_evaluated;
        $this->truncated       = $truncated;
        $this->coverage        = $coverage;
        $this->failed          = $failed;
        $this->counts          = $clean_counts;
    }

    /**
     * Headline: failure first (a rule broke — nothing below is
     * trustworthy), then coverage (partial scope is never
     * findings-free), then evidence.
     */
    public function state(): string
    {
        if ($this->failed) {
            return self::STATE_FAILED;
        }

        if ($this->coverage === self::COVERAGE_INCOMPLETE) {
            return self::STATE_INCOMPLETE;
        }

        if ($this->observations === []) {
            return self::STATE_NO_FINDINGS_IN_COMPLETED_SCOPE;
        }

        return self::STATE_FINDINGS_PRESENT;
    }

    /**
     * @return PlacementObservation[]
     */
    public function observations(): array
    {
        return $this->observations;
    }

    public function files_examined(): int
    {
        return $this->files_examined;
    }

    public function rules_evaluated(): int
    {
        return $this->rules_evaluated;
    }

    public function truncated(): bool
    {
        return $this->truncated;
    }

    public function coverage(): string
    {
        return $this->coverage;
    }

    public function failed(): bool
    {
        return $this->failed;
    }

    /**
     * @return array<string,int>
     */
    public function counts(): array
    {
        return $this->counts;
    }
}
