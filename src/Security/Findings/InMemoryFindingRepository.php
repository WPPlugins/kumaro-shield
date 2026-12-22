<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

/**
 * In-memory finding repository (M5.9 foundation).
 *
 * Deterministic port implementation for tests, tooling, and any
 * caller that needs finding lifecycle without a database. Shares
 * the row codec with the SQL repository, so domain semantics
 * (run-level dedup, transitions, resolution guards, listing
 * shape) are identical by construction — only durability
 * differs. Mirrors the InMemoryScanRunRepository precedent:
 * memory-backed today, swappable for the WordPress repository
 * without caller changes.
 */
final class InMemoryFindingRepository implements FindingRepository
{
    /**
     * @var array<string,array<string,mixed>> Fingerprint => row.
     */
    private $rows = [];

    /**
     * @var array<int,string> Record ID => fingerprint.
     */
    private $by_id = [];

    /**
     * @var int
     */
    private $next_id = 1;

    public function record(FindingCandidate $candidate, string $run_id, int $now): Finding
    {
        FindingRowCodec::assert_run_id($run_id);
        FindingRowCodec::assert_timestamp($now);

        $fingerprint = $candidate->fingerprint();

        if (!isset($this->rows[$fingerprint])) {
            $row       = FindingRowCodec::to_insert_row($candidate, $run_id, $now);
            $row['id'] = $this->next_id;

            $this->rows[$fingerprint]   = $row;
            $this->by_id[$this->next_id] = $fingerprint;
            $this->next_id++;

            return FindingRowCodec::hydrate($row);
        }

        $existing = FindingRowCodec::hydrate($this->rows[$fingerprint]);
        $step     = FindingRowCodec::recurrence_updates($existing, $candidate, $run_id, $now);

        if ($step === null) {
            return $existing;
        }

        foreach ($step['updates'] as $column => $value) {
            $this->rows[$fingerprint][$column] = $value;
        }

        // Occurrence accounting stays atomic with the update:
        // one distinct run, one increment — same-run replays
        // never reach this branch (the codec returns null).
        $this->rows[$fingerprint]['occurrence_count'] = $existing->occurrence_count() + 1;

        return FindingRowCodec::hydrate($this->rows[$fingerprint]);
    }

    public function find_by_id(int $id): ?Finding
    {
        if (!isset($this->by_id[$id])) {
            return null;
        }

        return FindingRowCodec::hydrate($this->rows[$this->by_id[$id]]);
    }

    public function find_by_fingerprint(string $fingerprint): ?Finding
    {
        if ($fingerprint === '' || !isset($this->rows[$fingerprint])) {
            return null;
        }

        return FindingRowCodec::hydrate($this->rows[$fingerprint]);
    }

    public function list(FindingQuery $query): FindingPage
    {
        $findings = [];

        foreach ($this->rows as $row) {
            if ($query->status() !== null && $row['status'] !== $query->status()) {
                continue;
            }

            if ($query->severity() !== null && $row['severity'] !== $query->severity()) {
                continue;
            }

            if ($query->source_type() !== null && $row['source_type'] !== $query->source_type()) {
                continue;
            }

            if ($query->zone() !== null && $row['zone'] !== $query->zone()) {
                continue;
            }

            $findings[] = FindingRowCodec::hydrate($row);
        }

        self::sort_findings($findings, $query->sort());

        $total = count($findings);
        $items = array_slice($findings, $query->offset(), $query->limit());

        return FindingPage::create($items, $total, $query->limit(), $query->offset());
    }

    public function acknowledge(int $id, int $user_id, string $reason, int $now): Finding
    {
        self::assert_reviewer($user_id);
        self::assert_reason($reason);
        FindingRowCodec::assert_timestamp($now);

        $finding = $this->find_by_id($id);

        if ($finding === null) {
            throw new FindingTransitionException('Finding does not exist.');
        }

        if ($finding->status() === FindingStatus::ACKNOWLEDGED) {
            return $finding;
        }

        if (!FindingStatus::can_transition($finding->status(), FindingStatus::ACKNOWLEDGED)) {
            throw new FindingTransitionException('Finding cannot be acknowledged from its current status.');
        }

        $fingerprint = $finding->fingerprint();

        $this->rows[$fingerprint]['status']        = FindingStatus::ACKNOWLEDGED;
        $this->rows[$fingerprint]['reviewed_at']   = FindingRowCodec::format_time($now);
        $this->rows[$fingerprint]['reviewed_by']   = $user_id;
        $this->rows[$fingerprint]['review_reason'] = $reason;
        $this->rows[$fingerprint]['updated_at']    = FindingRowCodec::format_time($now);

        return FindingRowCodec::hydrate($this->rows[$fingerprint]);
    }

    public function resolve_absent(
        string $source_type,
        string $completed_run_id,
        FindingCoverage $coverage,
        int $now
    ): int {
        FindingSourceType::assert_valid($source_type);
        FindingRowCodec::assert_run_id($completed_run_id);
        FindingRowCodec::assert_timestamp($now);
        $coverage->require_complete();

        if ($coverage->source_type() !== $source_type) {
            throw new \InvalidArgumentException('Resolution coverage must attest the resolved source type.');
        }

        $resolved = 0;
        $stamp    = FindingRowCodec::format_time($now);

        foreach ($this->rows as $fingerprint => $row) {
            if ($row['source_type'] !== $source_type) {
                continue;
            }

            if ($row['status'] !== FindingStatus::OPEN && $row['status'] !== FindingStatus::ACKNOWLEDGED) {
                continue;
            }

            if ($row['last_seen_run_id'] === $completed_run_id) {
                continue;
            }

            $this->rows[$fingerprint]['status']     = FindingStatus::RESOLVED;
            $this->rows[$fingerprint]['resolution'] = FindingResolution::RESCAN_ABSENT;
            $this->rows[$fingerprint]['updated_at'] = $stamp;
            $resolved++;
        }

        return $resolved;
    }

    /**
     * @param Finding[] $findings
     */
    private static function sort_findings(array &$findings, string $sort): void
    {
        if ($sort === FindingQuery::SORT_ID_ASC) {
            usort($findings, static function (Finding $a, Finding $b): int {
                return $a->id() <=> $b->id();
            });

            return;
        }

        if ($sort === FindingQuery::SORT_ID_DESC) {
            usort($findings, static function (Finding $a, Finding $b): int {
                return $b->id() <=> $a->id();
            });

            return;
        }

        if ($sort === FindingQuery::SORT_LAST_SEEN_ASC) {
            usort($findings, static function (Finding $a, Finding $b): int {
                $order = $a->last_seen_at() <=> $b->last_seen_at();

                return $order !== 0 ? $order : ($a->id() <=> $b->id());
            });

            return;
        }

        usort($findings, static function (Finding $a, Finding $b): int {
            $order = $b->last_seen_at() <=> $a->last_seen_at();

            return $order !== 0 ? $order : ($b->id() <=> $a->id());
        });
    }

    /**
     * @throws \InvalidArgumentException On bad reviewers.
     */
    public static function assert_reviewer(int $user_id): void
    {
        if ($user_id < 1) {
            throw new \InvalidArgumentException('Finding reviewer must be a positive user ID.');
        }
    }

    /**
     * @throws \InvalidArgumentException On bad reasons.
     */
    public static function assert_reason(string $reason): void
    {
        if ($reason === '' || strlen($reason) > Finding::MAX_REVIEW_REASON_LENGTH) {
            throw new \InvalidArgumentException('Finding review reason must be 1-500 chars.');
        }
    }
}
