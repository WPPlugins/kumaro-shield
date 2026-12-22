<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\ScanScheduling;

use Kumaro\Shield\Security\Event\Persistence\PersistenceException;
use Kumaro\Shield\Security\Scanner\Filesystem\InvalidScanRootException;
use Kumaro\Shield\Security\Scanner\Filesystem\ScanRoot;
use Kumaro\Shield\Security\Scanner\Inventory\ScanBudget;
use Kumaro\Shield\Security\Scanner\Run\ScanCursor;
use Kumaro\Shield\Security\Scanner\Run\ScanErrorCode;
use Kumaro\Shield\Security\Scanner\Run\ScanRun;
use Kumaro\Shield\Security\Scanner\Run\ScanRunException;
use Kumaro\Shield\Security\Scanner\Run\ScanRunStatus;
/**
 * Scan-run row codec (M5.10 durable scheduling).
 *
 * The single translation point between durable rows and domain
 * runs: insert/update-row shaping, fail-closed hydration, bounded
 * JSON (cursor and zone counts — encode/decode, never PHP
 * serialization), and UTC DATETIME conversion for row stamps.
 *
 * Corruption policy: cursor-shaped problems surface as
 * ScanRunException(CURSOR_INVALID) — the continuation path fails
 * closed on them without traversal — while every other malformed
 * field surfaces as PersistenceException (storage corruption,
 * never a traversable run). No absolute outside paths, no file
 * contents, no secrets: the cursor carries root-relative
 * positions only.
 */
final class ScanRunRowCodec
{
    public const DATETIME_FORMAT = 'Y-m-d H:i:s';

    /**
     * @return array<string,string|int|float|bool|null>
     *
     * @throws PersistenceException On encoding failure or overflow.
     */
    public static function to_insert_row(ScanRun $run, int $now): array
    {
        self::assert_timestamp($now);

        $row = self::to_update_row($run, $now);
        $row['created_at'] = self::format_time($now);

        return $row;
    }

    /**
     * @return array<string,string|int|float|bool|null>
     *
     * @throws PersistenceException On encoding failure or overflow.
     */
    public static function to_update_row(ScanRun $run, int $now): array
    {
        self::assert_timestamp($now);

        $scope = $run->scope()->to_array();

        return [
            'id'                   => $run->id(),
            'scope_type'           => $scope['type'],
            'scope_zone'           => isset($scope['zone']) ? $scope['zone'] : null,
            'active_scope'         => ScanRunStatus::is_terminal($run->status())
                ? null
                : ScanRunSchema::active_scope_key($scope['type'], isset($scope['zone']) ? $scope['zone'] : null),
            'status'               => $run->status(),
            'cursor_json'          => self::encode_cursor($run),
            'root_flavor'          => $run->root()->flavor(),
            'root_canonical'       => $run->root()->canonical(),
            'state_version'        => $run->state_version(),
            'lease_token'          => $run->lease() === null ? null : $run->lease()->token(),
            'lease_generation'     => $run->lease() === null ? null : $run->lease()->generation(),
            'lease_acquired_at'    => $run->lease() === null ? null : $run->lease()->acquired_at(),
            'lease_expires_at'     => $run->lease() === null ? null : $run->lease()->expires_at(),
            'batch_count'          => $run->batch_count(),
            'entries_processed'    => $run->entries(),
            'directories_processed' => $run->directories(),
            'symlinks_skipped'     => $run->symlinks(),
            'unsafe_targets'       => $run->unsafe_targets(),
            'unreadable_entries'   => $run->unreadable_entries(),
            'unreadable_subtrees'  => $run->unreadable_subtrees(),
            'disappeared_entries'  => $run->disappeared(),
            'depth_cut'            => $run->depth_cut(),
            'had_symlink'          => $run->had_symlink() ? 1 : 0,
            'had_unsafe'           => $run->had_unsafe() ? 1 : 0,
            'had_unreadable_subtree' => $run->had_unreadable_subtree() ? 1 : 0,
            'had_hard_limit'       => $run->had_hard_limit() ? 1 : 0,
            'had_depth_cut'        => $run->had_depth_cut() ? 1 : 0,
            'zone_counts_json'     => self::encode_zones($run->zone_counts()),
            'failure_code'         => $run->failure_code(),
            'limit_reason'         => $run->limit_reason(),
            'started_at'           => $run->started_at(),
            'run_updated_at'       => $run->updated_at(),
            'completed_at'         => $run->completed_at(),
            'updated_at'           => self::format_time($now),
        ];
    }

    /**
     * @param array<string,mixed> $row
     *
     * @throws ScanRunException CURSOR_INVALID on cursor-shaped corruption.
     * @throws PersistenceException On any other corrupt field.
     */
    public static function hydrate(array $row, ScanBudget $budget): ScanRun
    {
        $scope_data = [
            'type' => self::row_string($row, 'scope_type'),
        ];

        $zone = self::row_nullable_string($row, 'scope_zone');

        if ($zone !== null) {
            $scope_data['zone'] = $zone;
        }

        $cursor_data = self::decode_cursor_or_fail(self::row_nullable_string($row, 'cursor_json'));

        try {
            $root = ScanRoot::from_canonical(
                self::row_string($row, 'root_canonical'),
                self::row_string($row, 'root_flavor')
            );
        } catch (InvalidScanRootException $e) {
            throw new PersistenceException('Stored scan-run root failed validation.');
        } catch (PersistenceException $e) {
            throw $e;
        }

        $lease_data = self::lease_parts($row);

        $counters = [
            'entries'            => self::row_counter($row, 'entries_processed'),
            'directories'        => self::row_counter($row, 'directories_processed'),
            'symlinks'           => self::row_counter($row, 'symlinks_skipped'),
            'unsafe'             => self::row_counter($row, 'unsafe_targets'),
            'unreadable_entries' => self::row_counter($row, 'unreadable_entries'),
            'unreadable_subtrees' => self::row_counter($row, 'unreadable_subtrees'),
            'disappeared'        => self::row_counter($row, 'disappeared_entries'),
            'depth_cut'          => self::row_counter($row, 'depth_cut'),
        ];

        $flags = [
            'had_symlink'            => self::row_flag($row, 'had_symlink'),
            'had_unsafe'             => self::row_flag($row, 'had_unsafe'),
            'had_unreadable_subtree' => self::row_flag($row, 'had_unreadable_subtree'),
            'had_hard_limit'         => self::row_flag($row, 'had_hard_limit'),
            'had_depth_cut'          => self::row_flag($row, 'had_depth_cut'),
        ];

        // Row stamps are validated for shape (corruption signal)
        // but carry no domain meaning beyond the domain clocks.
        self::parse_time(self::row_string($row, 'created_at'), 'created_at');
        self::parse_time(self::row_string($row, 'updated_at'), 'updated_at');

        try {
            return ScanRun::reconstitute(
                self::row_string($row, 'id'),
                $scope_data,
                self::row_string($row, 'status'),
                $cursor_data,
                $root,
                $budget,
                self::row_counter($row, 'state_version', 1),
                $lease_data,
                self::row_counter($row, 'batch_count'),
                $counters,
                $flags,
                self::decode_zones(self::row_string($row, 'zone_counts_json')),
                self::row_nullable_bounded($row, 'failure_code', 64),
                self::row_nullable_bounded($row, 'limit_reason', 64),
                self::row_nullable_counter($row, 'started_at'),
                self::row_nullable_counter($row, 'run_updated_at'),
                self::row_nullable_counter($row, 'completed_at')
            );
        } catch (ScanRunException $e) {
            if ($e->error_code() === ScanErrorCode::CURSOR_INVALID) {
                throw $e;
            }

            throw new PersistenceException('Stored scan-run row failed validation.');
        }
    }

    /**
     * @throws PersistenceException On encoding failure or overflow.
     */
    private static function encode_cursor(ScanRun $run): ?string
    {
        $cursor = $run->cursor();

        if ($cursor === null) {
            return null;
        }

        $json = json_encode($cursor->to_array(), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        if (!is_string($json)) {
            throw new PersistenceException('Scan-run cursor could not be encoded.');
        }

        if (strlen($json) > ScanCursor::MAX_SERIALIZED_BYTES) {
            throw new PersistenceException('Scan-run cursor exceeds the storage bound.');
        }

        return $json;
    }

    /**
     * @param array<string,int> $zones
     *
     * @throws PersistenceException On encoding failure or overflow.
     */
    private static function encode_zones(array $zones): string
    {
        $json = json_encode($zones, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        if (!is_string($json)) {
            throw new PersistenceException('Scan-run zone counts could not be encoded.');
        }

        if (strlen($json) > 4096) {
            throw new PersistenceException('Scan-run zone counts exceed the storage bound.');
        }

        return $json;
    }

    /**
     * Cursor-shaped corruption (non-JSON, oversized, non-object)
     * is a CURSOR_INVALID fail-closed — the continuation path
     * refuses traversal on it — while deeper cursor content
     * problems surface from reconstitute with the same code.
     *
     * @return array<string,mixed>|null
     *
     * @throws ScanRunException CURSOR_INVALID on cursor-shaped corruption.
     */
    private static function decode_cursor_or_fail(?string $raw): ?array
    {
        try {
            return self::decode_cursor($raw);
        } catch (PersistenceException $e) {
            throw new ScanRunException('Stored scan cursor failed validation.', ScanErrorCode::CURSOR_INVALID); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }
    }

    /**
     * @return array<string,mixed>|null
     *
     * @throws PersistenceException On malformed cursor JSON.
     */
    private static function decode_cursor(?string $raw): ?array
    {
        if ($raw === null) {
            return null;
        }

        if (strlen($raw) > ScanCursor::MAX_SERIALIZED_BYTES) {
            throw new PersistenceException('Stored scan-run cursor exceeds the storage bound.');
        }

        $decoded = json_decode($raw, true);

        if (!is_array($decoded)) {
            throw new PersistenceException('Stored scan-run cursor is not a JSON object.');
        }

        $clean = [];

        foreach ($decoded as $key => $value) {
            if (!is_string($key)) {
                throw new PersistenceException('Stored scan-run cursor carries a non-string key.');
            }

            $clean[$key] = $value;
        }

        return $clean;
    }

    /**
     * @return array<array-key,mixed>
     *
     * @throws PersistenceException On malformed zone JSON.
     */
    private static function decode_zones(string $raw): array
    {
        $decoded = json_decode($raw, true);

        if (!is_array($decoded)) {
            throw new PersistenceException('Stored scan-run zone counts are not a JSON object.');
        }

        return $decoded;
    }

    /**
     * @param array<string,mixed> $row
     *
     * @return array<string,mixed>|null
     *
     * @throws PersistenceException On half-present leases.
     */
    private static function lease_parts(array $row): ?array
    {
        $token      = self::row_nullable_string($row, 'lease_token');
        $generation = self::row_nullable_counter($row, 'lease_generation', 1);
        $acquired   = self::row_nullable_counter($row, 'lease_acquired_at');
        $expires    = self::row_nullable_counter($row, 'lease_expires_at');

        if ($token === null && $generation === null && $acquired === null && $expires === null) {
            return null;
        }

        if ($token === null || $generation === null || $acquired === null || $expires === null) {
            throw new PersistenceException('Stored scan-run lease is half-present.');
        }

        return [
            'token'       => $token,
            'generation'  => $generation,
            'acquired_at' => $acquired,
            'expires_at'  => $expires,
        ];
    }

    public static function format_time(int $timestamp): string
    {
        return gmdate(self::DATETIME_FORMAT, $timestamp);
    }

    /**
     * @param mixed $raw
     *
     * @throws PersistenceException On malformed timestamps.
     */
    public static function parse_time($raw, string $field): int
    {
        if (!is_string($raw) || $raw === '') {
            throw new PersistenceException('Stored scan-run timestamp is missing.');
        }

        $moment = \DateTimeImmutable::createFromFormat(
            self::DATETIME_FORMAT,
            $raw,
            new \DateTimeZone('UTC')
        );

        if ($moment === false) {
            throw new PersistenceException('Stored scan-run timestamp is malformed.');
        }

        return $moment->getTimestamp();
    }

    /**
     * @throws \InvalidArgumentException On bad timestamps.
     */
    public static function assert_timestamp(int $now): void
    {
        if ($now < 0) {
            throw new \InvalidArgumentException('Scan-run timestamps must be non-negative.');
        }
    }

    /**
     * @param array<string,mixed> $row
     *
     * @throws PersistenceException
     */
    private static function row_string(array $row, string $field): string
    {
        if (!isset($row[$field]) || !is_string($row[$field])) {
            throw new PersistenceException('Stored scan-run row is missing text.');
        }

        return $row[$field];
    }

    /**
     * @param array<string,mixed> $row
     *
     * @return string|null
     *
     * @throws PersistenceException
     */
    private static function row_nullable_string(array $row, string $field)
    {
        if (!array_key_exists($field, $row) || $row[$field] === null) {
            return null;
        }

        if (!is_string($row[$field])) {
            throw new PersistenceException('Stored scan-run row carries a non-string value.');
        }

        return $row[$field];
    }

    /**
     * @param array<string,mixed> $row
     *
     * @return string|null
     *
     * @throws PersistenceException
     */
    private static function row_nullable_bounded(array $row, string $field, int $max_bytes)
    {
        $value = self::row_nullable_string($row, $field);

        if ($value !== null && ($value === '' || strlen($value) > $max_bytes)) {
            throw new PersistenceException('Stored scan-run row text is out of bound.');
        }

        return $value;
    }

    /**
     * @param array<string,mixed> $row
     *
     * @throws PersistenceException
     */
    private static function row_counter(array $row, string $field, int $minimum = 0): int
    {
        if (!array_key_exists($field, $row)) {
            throw new PersistenceException('Stored scan-run row is missing a counter.');
        }

        $value = $row[$field];

        if (is_int($value)) {
            $number = $value;
        } elseif (is_string($value) && ctype_digit($value)) {
            $number = (int) $value;
        } else {
            throw new PersistenceException('Stored scan-run row carries a non-integer counter.');
        }

        if ($number < $minimum) {
            throw new PersistenceException('Stored scan-run row counter is out of range.');
        }

        return $number;
    }

    /**
     * @param array<string,mixed> $row
     *
     * @return int|null
     *
     * @throws PersistenceException
     */
    private static function row_nullable_counter(array $row, string $field, int $minimum = 0)
    {
        if (!array_key_exists($field, $row) || $row[$field] === null) {
            return null;
        }

        return self::row_counter($row, $field, $minimum);
    }

    /**
     * @param array<string,mixed> $row
     *
     * @throws PersistenceException
     */
    private static function row_flag(array $row, string $field): bool
    {
        if (!array_key_exists($field, $row)) {
            throw new PersistenceException('Stored scan-run row is missing a coverage flag.');
        }

        $value = $row[$field];

        if ($value === 1 || $value === true || $value === '1') {
            return true;
        }

        if ($value === 0 || $value === false || $value === '0') {
            return false;
        }

        throw new PersistenceException('Stored scan-run row carries a non-boolean flag.');
    }
}
