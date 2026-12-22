<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

use Kumaro\Shield\Security\Event\Persistence\DatabaseConnection;
use Kumaro\Shield\Security\Event\Persistence\PersistenceException;

/**
 * WordPress finding repository (M5.9 foundation).
 *
 * SQL port implementation behind FindingRepository: fixed
 * statement shapes with separately bound values (table name is
 * trusted fixed composition — prefix plus constant — values
 * only via placeholders), no direct driver use (the shared
 * DatabaseConnection seam owns the driver).
 *
 * Race safety without SELECT-then-INSERT hope: the fingerprint
 * UNIQUE key is the backstop (duplicate insert re-reads the
 * winner), and recurrence uses a single conditional UPDATE
 * (`... WHERE fingerprint = %s AND last_seen_run_id != %s`)
 * so same-run concurrent replays collapse to one occurrence
 * while distinct-run concurrent recurrences each increment
 * atomically — no lost increments, no double counts.
 */
final class WordPressFindingRepository implements FindingRepository
{
    private const COLUMNS = '`id`, `fingerprint`, `source_type`, `source_id`, `relative_path`, '
        . '`zone`, `severity`, `confidence`, `title`, `summary`, `status`, '
        . '`first_seen_at`, `last_seen_at`, `occurrence_count`, `reviewed_at`, '
        . '`reviewed_by`, `review_reason`, `resolution`, `metadata_json`, '
        . '`evidence_version`, `first_seen_run_id`, `last_seen_run_id`, '
        . '`created_at`, `updated_at`';

    /**
     * @var DatabaseConnection
     */
    private $connection;

    /**
     * @var string
     */
    private $table;

    /**
     * @throws \InvalidArgumentException On empty table names.
     */
    public function __construct(DatabaseConnection $connection, string $table)
    {
        if ($table === '' || strpos($table, "\0") !== false) {
            throw new \InvalidArgumentException('Finding repository requires a table name.');
        }

        $this->connection = $connection;
        $this->table      = $table;
    }

    public function record(FindingCandidate $candidate, string $run_id, int $now): Finding
    {
        FindingRowCodec::assert_run_id($run_id);
        FindingRowCodec::assert_timestamp($now);

        $row = $this->fetch_row_by_fingerprint($candidate->fingerprint());

        if ($row === null) {
            try {
                $this->connection->insert($this->table, FindingRowCodec::to_insert_row($candidate, $run_id, $now));
            } catch (PersistenceException $e) {
                // Concurrent insert won the race: re-read the
                // winner instead of surfacing a duplicate error.
                $row = $this->fetch_row_by_fingerprint($candidate->fingerprint());

                if ($row === null) {
                    throw $e;
                }
            }

            if ($row === null) {
                $row = $this->fetch_row_by_fingerprint($candidate->fingerprint());

                if ($row === null) {
                    throw new PersistenceException('Finding record could not be read after insert.');
                }
            }
        }

        $existing = FindingRowCodec::hydrate($row);
        $step     = FindingRowCodec::recurrence_updates($existing, $candidate, $run_id, $now);

        if ($step === null) {
            return $existing;
        }

        $updates  = $step['updates'];
        $reopened = $step['reopened'];

        if ($reopened) {
            $this->connection->execute(
                'UPDATE `' . $this->table . '` SET `last_seen_at` = %s, `last_seen_run_id` = %s, '
                . '`occurrence_count` = `occurrence_count` + 1, `title` = %s, `summary` = %s, '
                . '`metadata_json` = %s, `evidence_version` = %s, `status` = %s, `resolution` = NULL, '
                . '`updated_at` = %s WHERE `fingerprint` = %s AND `last_seen_run_id` != %s',
                [
                    $updates['last_seen_at'],
                    $updates['last_seen_run_id'],
                    $updates['title'],
                    $updates['summary'],
                    $updates['metadata_json'],
                    $updates['evidence_version'],
                    FindingStatus::OPEN,
                    $updates['updated_at'],
                    $existing->fingerprint(),
                    $run_id,
                ]
            );
        } else {
            $this->connection->execute(
                'UPDATE `' . $this->table . '` SET `last_seen_at` = %s, `last_seen_run_id` = %s, '
                . '`occurrence_count` = `occurrence_count` + 1, `title` = %s, `summary` = %s, '
                . '`metadata_json` = %s, `evidence_version` = %s, '
                . '`updated_at` = %s WHERE `fingerprint` = %s AND `last_seen_run_id` != %s',
                [
                    $updates['last_seen_at'],
                    $updates['last_seen_run_id'],
                    $updates['title'],
                    $updates['summary'],
                    $updates['metadata_json'],
                    $updates['evidence_version'],
                    $updates['updated_at'],
                    $existing->fingerprint(),
                    $run_id,
                ]
            );
        }

        // Zero affected rows means a concurrent worker already
        // advanced this run: re-read whatever won.
        $fresh = $this->fetch_row_by_fingerprint($existing->fingerprint());

        if ($fresh === null) {
            throw new PersistenceException('Finding record disappeared during recurrence.');
        }

        return FindingRowCodec::hydrate($fresh);
    }

    public function find_by_id(int $id): ?Finding
    {
        if ($id < 1) {
            return null;
        }

        $row = $this->connection->fetch_one(
            'SELECT ' . self::COLUMNS . ' FROM `' . $this->table . '` WHERE `id` = %d',
            [$id]
        );

        if ($row === null) {
            return null;
        }

        return FindingRowCodec::hydrate($row);
    }

    public function find_by_fingerprint(string $fingerprint): ?Finding
    {
        FindingFingerprint::assert_valid($fingerprint);

        $row = $this->fetch_row_by_fingerprint($fingerprint);

        if ($row === null) {
            return null;
        }

        return FindingRowCodec::hydrate($row);
    }

    public function list(FindingQuery $query): FindingPage
    {
        $where  = [];
        $params = [];

        if ($query->status() !== null) {
            $where[]  = '`status` = %s';
            $params[] = $query->status();
        }

        if ($query->severity() !== null) {
            $where[]  = '`severity` = %s';
            $params[] = $query->severity();
        }

        if ($query->source_type() !== null) {
            $where[]  = '`source_type` = %s';
            $params[] = $query->source_type();
        }

        if ($query->zone() !== null) {
            $where[]  = '`zone` = %s';
            $params[] = $query->zone();
        }

        $suffix = $where === [] ? '' : (' WHERE ' . implode(' AND ', $where));

        $count_row = $this->connection->fetch_one(
            'SELECT COUNT(*) AS `total` FROM `' . $this->table . '`' . $suffix,
            $params
        );

        $total = 0;

        if ($count_row !== null && isset($count_row['total'])) {
            $raw = $count_row['total'];

            if (is_int($raw)) {
                $total = $raw;
            } elseif (is_string($raw) && ctype_digit($raw)) {
                $total = (int) $raw;
            }
        }

        $order = self::order_for($query->sort());

        $rows = $this->connection->fetch_all(
            'SELECT ' . self::COLUMNS . ' FROM `' . $this->table . '`' . $suffix . $order . ' LIMIT %d OFFSET %d',
            array_merge($params, [$query->limit(), $query->offset()])
        );

        $items = [];

        foreach ($rows as $row) {
            $items[] = FindingRowCodec::hydrate($row);
        }

        return FindingPage::create($items, $total, $query->limit(), $query->offset());
    }

    public function acknowledge(int $id, int $user_id, string $reason, int $now): Finding
    {
        InMemoryFindingRepository::assert_reviewer($user_id);
        InMemoryFindingRepository::assert_reason($reason);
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

        $stamp = FindingRowCodec::format_time($now);

        $this->connection->execute(
            'UPDATE `' . $this->table . '` SET `status` = %s, `reviewed_at` = %s, `reviewed_by` = %d, '
            . '`review_reason` = %s, `updated_at` = %s WHERE `id` = %d AND `status` = %s',
            [
                FindingStatus::ACKNOWLEDGED,
                $stamp,
                $user_id,
                $reason,
                $stamp,
                $id,
                FindingStatus::OPEN,
            ]
        );

        // Zero affected rows means a concurrent worker already
        // acknowledged (or resolved) this finding: re-read the
        // winner and converge idempotently where possible.
        $fresh = $this->find_by_id($id);

        if ($fresh === null) {
            throw new PersistenceException('Finding record disappeared during acknowledgement.');
        }

        if ($fresh->status() === FindingStatus::ACKNOWLEDGED) {
            return $fresh;
        }

        throw new FindingTransitionException('Finding changed status during acknowledgement.');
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

        return $this->connection->execute(
            'UPDATE `' . $this->table . '` SET `status` = %s, `resolution` = %s, `updated_at` = %s '
            . 'WHERE `source_type` = %s AND `status` IN (%s, %s) AND `last_seen_run_id` != %s',
            [
                FindingStatus::RESOLVED,
                FindingResolution::RESCAN_ABSENT,
                FindingRowCodec::format_time($now),
                $source_type,
                FindingStatus::OPEN,
                FindingStatus::ACKNOWLEDGED,
                $completed_run_id,
            ]
        );
    }

    /**
     * @return array<string,mixed>|null
     */
    private function fetch_row_by_fingerprint(string $fingerprint): ?array
    {
        return $this->connection->fetch_one(
            'SELECT ' . self::COLUMNS . ' FROM `' . $this->table . '` WHERE `fingerprint` = %s',
            [$fingerprint]
        );
    }

    private static function order_for(string $sort): string
    {
        if ($sort === FindingQuery::SORT_ID_ASC) {
            return ' ORDER BY `id` ASC';
        }

        if ($sort === FindingQuery::SORT_ID_DESC) {
            return ' ORDER BY `id` DESC';
        }

        if ($sort === FindingQuery::SORT_LAST_SEEN_ASC) {
            return ' ORDER BY `last_seen_at` ASC, `id` ASC';
        }

        return ' ORDER BY `last_seen_at` DESC, `id` DESC';
    }
}
