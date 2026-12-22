<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

use Kumaro\Shield\Security\Event\Persistence\PersistenceException;
use Kumaro\Shield\Security\Scanner\Run\ScanId;

/**
 * Finding row codec (M5.9 foundation).
 *
 * The single translation point between durable rows and domain
 * objects, shared by the SQL and in-memory repositories so both
 * ports behave identically: insert-row shaping, fail-closed
 * hydration (corrupt rows surface as PersistenceException,
 * never as half-built findings), bounded metadata JSON
 * (encode/decode, never PHP serialization), UTC DATETIME
 * conversion, and the pure recurrence state machine (same-run
 * replay vs distinct-run recurrence vs reopening).
 */
final class FindingRowCodec
{
    public const DATETIME_FORMAT = 'Y-m-d H:i:s';

    public const MAX_METADATA_BYTES = 8192;

    /**
     * @return array<string,string|int|float|bool|null>
     * @throws PersistenceException On metadata encoding failure.
     */
    public static function to_insert_row(FindingCandidate $candidate, string $run_id, int $now): array
    {
        self::assert_run_id($run_id);
        self::assert_timestamp($now);

        $stamp = self::format_time($now);

        return [
            'fingerprint'      => $candidate->fingerprint(),
            'source_type'      => $candidate->source_type(),
            'source_id'        => $candidate->source_id(),
            'relative_path'    => $candidate->relative_path(),
            'zone'             => $candidate->zone(),
            'severity'         => $candidate->severity(),
            'confidence'       => $candidate->confidence(),
            'title'            => $candidate->title(),
            'summary'          => $candidate->summary(),
            'status'           => FindingStatus::OPEN,
            'first_seen_at'    => $stamp,
            'last_seen_at'     => $stamp,
            'occurrence_count' => 1,
            'reviewed_at'      => null,
            'reviewed_by'      => null,
            'review_reason'    => null,
            'resolution'       => null,
            'metadata_json'    => self::encode_metadata($candidate->metadata()),
            'evidence_version' => $candidate->evidence_version(),
            'first_seen_run_id' => $run_id,
            'last_seen_run_id'  => $run_id,
            'created_at'       => $stamp,
            'updated_at'       => $stamp,
        ];
    }

    /**
     * Pure recurrence step: null means same-run replay (no state
     * change owed); otherwise column updates plus whether the
     * recurrence reopened a resolved finding.
     *
     * ACKNOWLEDGED findings stay acknowledged across identical
     * recurrence (review preserved, last-seen and count
     * advance); RESOLVED findings reopen to OPEN (never silently
     * remain resolved). Descriptive fields refresh from the
     * latest observation (offsets and reference versions
     * legitimately advance within one evidence identity).
     *
     * @return array{updates:array<string,string|null>,reopened:bool}|null
     */
    public static function recurrence_updates(
        Finding $existing,
        FindingCandidate $candidate,
        string $run_id,
        int $now
    ): ?array {
        self::assert_run_id($run_id);
        self::assert_timestamp($now);

        if ($existing->last_seen_run_id() === $run_id) {
            return null;
        }

        $updates = [
            'last_seen_at'     => self::format_time($now),
            'last_seen_run_id' => $run_id,
            'title'            => $candidate->title(),
            'summary'          => $candidate->summary(),
            'metadata_json'    => self::encode_metadata($candidate->metadata()),
            'evidence_version' => $candidate->evidence_version(),
            'updated_at'       => self::format_time($now),
        ];

        $reopened = false;

        if ($existing->status() === FindingStatus::RESOLVED) {
            $updates['status']     = FindingStatus::OPEN;
            $updates['resolution'] = null;
            $reopened              = true;
        }

        return ['updates' => $updates, 'reopened' => $reopened];
    }

    /**
     * @param array<string,mixed> $row
     * @throws PersistenceException On corrupt rows.
     */
    public static function hydrate(array $row): Finding
    {
        try {
            return Finding::create(
                self::row_int($row, 'id', 1),
                self::row_string($row, 'fingerprint'),
                self::row_string($row, 'source_type'),
                self::row_string($row, 'source_id'),
                self::row_string($row, 'relative_path'),
                self::row_nullable_string($row, 'zone'),
                self::row_string($row, 'severity'),
                self::row_string($row, 'confidence'),
                self::row_string($row, 'title'),
                self::row_string($row, 'summary'),
                self::row_string($row, 'status'),
                self::parse_time(self::row_string($row, 'first_seen_at'), 'first_seen_at'),
                self::parse_time(self::row_string($row, 'last_seen_at'), 'last_seen_at'),
                self::row_int($row, 'occurrence_count', 1),
                self::row_nullable_time($row, 'reviewed_at'),
                self::row_nullable_int($row, 'reviewed_by', 1),
                self::row_nullable_string($row, 'review_reason'),
                self::row_nullable_string($row, 'resolution'),
                self::decode_metadata(self::row_string($row, 'metadata_json')),
                self::row_string($row, 'evidence_version'),
                self::row_nullable_string($row, 'first_seen_run_id'),
                self::row_nullable_string($row, 'last_seen_run_id'),
                self::parse_time(self::row_string($row, 'created_at'), 'created_at'),
                self::parse_time(self::row_string($row, 'updated_at'), 'updated_at')
            );
        } catch (PersistenceException $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new PersistenceException('Stored finding row failed validation.');
        }
    }

    /**
     * @throws PersistenceException On encoding failure or overflow.
     */
    public static function encode_metadata(FindingMetadata $metadata): string
    {
        $json = json_encode($metadata->values(), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        if (!is_string($json)) {
            throw new PersistenceException('Finding metadata could not be encoded.');
        }

        if (strlen($json) > self::MAX_METADATA_BYTES) {
            throw new PersistenceException('Finding metadata exceeds the storage bound.');
        }

        return $json;
    }

    /**
     * @param mixed $raw
     * @throws PersistenceException On malformed metadata.
     */
    public static function decode_metadata($raw): FindingMetadata
    {
        if (!is_string($raw)) {
            throw new PersistenceException('Stored finding metadata is not a string.');
        }

        $decoded = json_decode($raw, true);

        if (!is_array($decoded)) {
            throw new PersistenceException('Stored finding metadata is not a JSON object.');
        }

        try {
            return FindingMetadata::create($decoded);
        } catch (\Throwable $e) {
            throw new PersistenceException('Stored finding metadata failed validation.');
        }
    }

    public static function format_time(int $timestamp): string
    {
        return gmdate(self::DATETIME_FORMAT, $timestamp);
    }

    /**
     * @param mixed $raw
     * @throws PersistenceException On malformed timestamps.
     */
    public static function parse_time($raw, string $field): int
    {
        if (!is_string($raw) || $raw === '') {
            throw new PersistenceException('Stored finding timestamp is missing.');
        }

        $moment = \DateTimeImmutable::createFromFormat(
            self::DATETIME_FORMAT,
            $raw,
            new \DateTimeZone('UTC')
        );

        if ($moment === false) {
            throw new PersistenceException('Stored finding timestamp is malformed.');
        }

        return $moment->getTimestamp();
    }

    /**
     * @throws \InvalidArgumentException On bad run IDs.
     */
    public static function assert_run_id(string $run_id): void
    {
        try {
            ScanId::assert_valid($run_id);
        } catch (\Throwable $e) {
            throw new \InvalidArgumentException('Finding run ID must be a valid scan run ID.');
        }
    }

    /**
     * @throws \InvalidArgumentException On bad timestamps.
     */
    public static function assert_timestamp(int $now): void
    {
        if ($now < 0) {
            throw new \InvalidArgumentException('Finding timestamps must be non-negative.');
        }
    }

    /**
     * @param array<string,mixed> $row
     * @throws PersistenceException
     */
    private static function row_string(array $row, string $field): string
    {
        if (!isset($row[$field]) || !is_string($row[$field])) {
            throw new PersistenceException('Stored finding row is missing text.');
        }

        return $row[$field];
    }

    /**
     * @param array<string,mixed> $row
     * @return string|null
     * @throws PersistenceException
     */
    private static function row_nullable_string(array $row, string $field)
    {
        if (!array_key_exists($field, $row) || $row[$field] === null) {
            return null;
        }

        if (!is_string($row[$field])) {
            throw new PersistenceException('Stored finding row carries a non-string value.');
        }

        return $row[$field];
    }

    /**
     * @param array<string,mixed> $row
     * @throws PersistenceException
     */
    private static function row_int(array $row, string $field, int $minimum): int
    {
        if (!isset($row[$field])) {
            throw new PersistenceException('Stored finding row is missing a counter.');
        }

        $value = $row[$field];

        if (is_int($value)) {
            $number = $value;
        } elseif (is_string($value) && ctype_digit($value)) {
            $number = (int) $value;
        } else {
            throw new PersistenceException('Stored finding row carries a non-integer counter.');
        }

        if ($number < $minimum) {
            throw new PersistenceException('Stored finding row counter is out of range.');
        }

        return $number;
    }

    /**
     * @param array<string,mixed> $row
     * @return int|null
     * @throws PersistenceException
     */
    private static function row_nullable_int(array $row, string $field, int $minimum)
    {
        if (!array_key_exists($field, $row) || $row[$field] === null) {
            return null;
        }

        return self::row_int($row, $field, $minimum);
    }

    /**
     * @param array<string,mixed> $row
     * @return int|null
     * @throws PersistenceException
     */
    private static function row_nullable_time(array $row, string $field)
    {
        if (!array_key_exists($field, $row) || $row[$field] === null) {
            return null;
        }

        if (!is_string($row[$field])) {
            throw new PersistenceException('Stored finding row carries a non-string timestamp.');
        }

        return self::parse_time($row[$field], $field);
    }
}
