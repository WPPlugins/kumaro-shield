<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Journal;

use Kumaro\Shield\Security\Event\Persistence\DatabaseConnection;
use Kumaro\Shield\Security\Event\Persistence\PersistenceException;
use Kumaro\Shield\Security\Hardening\Execution\HardeningBeforeState;
use Kumaro\Shield\Support\Identifier;

/**
 * WordPress-backed change-journal repository (M4.4 foundation).
 *
 * Explicit field mapping only — never PHP serialization, never
 * arbitrary updates. All variable values travel as bound
 * parameters against fixed, backticked identifiers; the table
 * name is trusted composition (prefix + fixed suffix) supplied
 * at construction. Before-state JSON is encoded inside start()
 * with byte-cap enforcement, and decoded with full shape
 * validation on every read: stored rows are untrusted, and
 * corrupt rows become PersistenceException — never trusted
 * rollback instructions.
 *
 * Finalization is compare-and-swap: the UPDATE only matches a
 * still-STARTED row, so a concurrent or repeated completion
 * cannot silently rewrite history. Identical re-finalization
 * succeeds idempotently; conflicting re-finalization and any
 * attempt to rewrite before-state or desired state fail loudly.
 */
final class WordPressHardeningChangeJournalRepository implements HardeningChangeJournalRepository
{
    /**
     * Hard ceiling for recent()/find_incomplete() listings.
     */
    public const MAX_RECENT_LIMIT = 100;

    /**
     * Rows removed per DELETE statement (bounded locks).
     */
    public const DELETE_BATCH_SIZE = 500;

    /**
     * Stored before-state JSON ceiling in bytes.
     */
    public const MAX_BEFORE_STATE_BYTES = 4096;

    /**
     * Canonical database datetime representation (always UTC).
     */
    public const DATETIME_FORMAT = 'Y-m-d H:i:s';

    /**
     * Lifecycle literal for STARTED rows in fixed statements.
     */
    public const STATUS_STARTED = 'started';

    /**
     * @var DatabaseConnection
     */
    private $connection;

    /**
     * @var string Fixed trusted table name.
     */
    private $table;

    /**
     * @var HardeningJournalStatePolicy Durability gate for before-state keys.
     */
    private $state_policy;

    /**
     * @throws \InvalidArgumentException On an empty table name.
     */
    public function __construct(
        DatabaseConnection $connection,
        string $table,
        ?HardeningJournalStatePolicy $state_policy = null
    ) {
        if ($table === '') {
            throw new \InvalidArgumentException('Hardening journal repository requires a table name.');
        }

        $this->connection   = $connection;
        $this->table        = $table;
        $this->state_policy = $state_policy !== null ? $state_policy : HardeningJournalStatePolicy::default();
    }

    /**
     * @throws \InvalidArgumentException When the entry is not started.
     * @throws PersistenceException On duplicate identity, policy breach, encoding breach, or storage failure.
     */
    public function start(HardeningChangeJournalEntry $entry): void
    {
        if (!$entry->status()->is_started()) {
            throw new \InvalidArgumentException(
                sprintf('Journal entry "%s" must be started before persistence.', $entry->id()) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        $this->assert_state_allowed($entry);

        if ($this->find_by_id($entry->id()) !== null) {
            throw new PersistenceException(
                sprintf('Hardening journal entry "%s" is already started.', $entry->id()) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        $this->connection->insert($this->table, [
            'journal_id'        => $entry->id(),
            'control_id'        => $entry->control_id(),
            'status'            => $entry->status()->value(),
            'desired_state'     => $entry->desired_state_code(),
            'before_state_json' => $this->encode_before_state($entry),
            'verification'      => $entry->verification()->value(),
            'rollback_status'   => $entry->rollback()->value(),
            'audit_recorded'    => $entry->is_audit_recorded() ? 1 : 0,
            'started_at'        => $entry->started_at()->format(self::DATETIME_FORMAT),
            'completed_at'      => null,
        ]);
    }

    /**
     * @throws \InvalidArgumentException When the completed entry is malformed or mismatched.
     * @throws PersistenceException On unknown identity, history rewrite, conflict, corruption, or storage failure.
     */
    public function complete(string $journal_id, HardeningChangeJournalEntry $completed): void
    {
        HardeningJournalId::assert_valid($journal_id);

        if ($completed->status()->is_started()) {
            throw new \InvalidArgumentException(
                sprintf('Journal completion for "%s" requires a completed entry.', $journal_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        if ($completed->id() !== $journal_id) {
            throw new \InvalidArgumentException(
                sprintf('Journal completion identity "%s" does not match entry "%s".', $completed->id(), $journal_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        $stored = $this->find_by_id($journal_id);

        if ($stored === null) {
            throw new PersistenceException(
                sprintf('Unknown hardening journal entry "%s".', $journal_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        if (!$stored->status()->is_started()) {
            if ($stored->equals($completed)) {
                return;
            }

            throw new PersistenceException(
                sprintf('Hardening journal entry "%s" is already finalized with a different outcome.', $journal_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        if ($completed->before_state()->values() !== $stored->before_state()->values()) {
            throw new PersistenceException(
                sprintf('Hardening journal entry "%s" before-state must never be rewritten.', $journal_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        if ($completed->desired_state_code() !== $stored->desired_state_code()) {
            throw new PersistenceException(
                sprintf('Hardening journal entry "%s" desired state must never be rewritten.', $journal_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        $completed_at = $completed->completed_at();

        if ($completed_at === null) {
            throw new \InvalidArgumentException(
                sprintf('Journal completion for "%s" requires a completion instant.', $journal_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        $affected = $this->connection->execute(
            'UPDATE `' . $this->table . '`'
            . ' SET `status` = %s, `verification` = %s, `rollback_status` = %s, `audit_recorded` = %d, `completed_at` = %s'
            . ' WHERE `journal_id` = %s AND `status` = %s',
            [
                $completed->status()->value(),
                $completed->verification()->value(),
                $completed->rollback()->value(),
                $completed->is_audit_recorded() ? 1 : 0,
                $completed_at->format(self::DATETIME_FORMAT),
                $journal_id,
                self::STATUS_STARTED,
            ]
        );

        if ($affected === 1) {
            return;
        }

        $reread = $this->find_by_id($journal_id);

        if ($reread !== null && !$reread->status()->is_started() && $reread->equals($completed)) {
            return;
        }

        throw new PersistenceException(
            sprintf('Hardening journal entry "%s" could not be finalized exactly once.', $journal_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        );
    }

    /**
     * @throws PersistenceException On storage failure or corrupt rows.
     */
    public function find_by_id(string $journal_id): ?HardeningChangeJournalEntry
    {
        HardeningJournalId::assert_valid($journal_id);

        $row = $this->connection->fetch_one(
            'SELECT `journal_id`, `control_id`, `status`, `desired_state`, `before_state_json`,'
            . ' `verification`, `rollback_status`, `audit_recorded`, `started_at`, `completed_at`'
            . ' FROM `' . $this->table . '` WHERE `journal_id` = %s',
            [$journal_id]
        );

        if ($row === null) {
            return null;
        }

        return self::hydrate($row);
    }

    /**
     * @return HardeningChangeJournalEntry[]
     * @throws \InvalidArgumentException On out-of-range limits.
     * @throws PersistenceException On storage failure or corrupt rows.
     */
    public function recent(int $limit): array
    {
        self::assert_limit($limit);

        $rows = $this->connection->fetch_all(
            'SELECT `journal_id`, `control_id`, `status`, `desired_state`, `before_state_json`,'
            . ' `verification`, `rollback_status`, `audit_recorded`, `started_at`, `completed_at`'
            . ' FROM `' . $this->table . '` ORDER BY `started_at` DESC, `id` DESC LIMIT %d',
            [$limit]
        );

        $entries = [];

        foreach ($rows as $row) {
            $entries[] = self::hydrate($row);
        }

        return $entries;
    }

    /**
     * @return HardeningChangeJournalEntry[]
     * @throws \InvalidArgumentException On out-of-range limits.
     * @throws PersistenceException On storage failure or corrupt rows.
     */
    public function find_incomplete(int $limit): array
    {
        self::assert_limit($limit);

        $rows = $this->connection->fetch_all(
            'SELECT `journal_id`, `control_id`, `status`, `desired_state`, `before_state_json`,'
            . ' `verification`, `rollback_status`, `audit_recorded`, `started_at`, `completed_at`'
            . ' FROM `' . $this->table . '` WHERE `status` = %s ORDER BY `started_at` DESC, `id` DESC LIMIT %d',
            [self::STATUS_STARTED, $limit]
        );

        $entries = [];

        foreach ($rows as $row) {
            $entries[] = self::hydrate($row);
        }

        return $entries;
    }

    /**
     * Delete completed records finished strictly before $cutoff
     * (the boundary instant itself is preserved). Incomplete
     * records are never eligible, regardless of age. Oldest
     * first, in bounded batches.
     *
     * @throws PersistenceException On storage failure.
     */
    public function delete_completed_older_than(\DateTimeImmutable $cutoff): int
    {
        $boundary = $cutoff->setTimezone(new \DateTimeZone('UTC'))->format(self::DATETIME_FORMAT);
        $total    = 0;

        do {
            $deleted = $this->connection->execute(
                'DELETE FROM `' . $this->table . '`'
                . ' WHERE `status` != %s AND `completed_at` < %s ORDER BY `completed_at` ASC LIMIT %d',
                [self::STATUS_STARTED, $boundary, self::DELETE_BATCH_SIZE]
            );
            $total += $deleted;
        } while ($deleted >= self::DELETE_BATCH_SIZE);

        return $total;
    }

    /**
     * @throws \InvalidArgumentException On out-of-range limits.
     */
    private static function assert_limit(int $limit): void
    {
        if ($limit < 1 || $limit > self::MAX_RECENT_LIMIT) {
            throw new \InvalidArgumentException(
                sprintf('Journal listing limit must be between 1 and %d.', self::MAX_RECENT_LIMIT) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }
    }

    /**
     * @throws PersistenceException When a before-state key is not durable-safe.
     */
    private function assert_state_allowed(HardeningChangeJournalEntry $entry): void
    {
        foreach ($entry->before_state()->values() as $key => $value) {
            if (!$this->state_policy->is_allowed($entry->control_id(), $key)) {
                throw new PersistenceException(
                    sprintf(
                        'Hardening journal before-state key "%s" for "%s" is not durable-safe.',
                        $key, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                        $entry->control_id() // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    )
                );
            }
        }
    }

    /**
     * Deterministic JSON encoding with byte-cap enforcement. Any
     * encoding failure or cap breach fails visibly — a record is
     * never persisted half-encoded.
     *
     * @throws PersistenceException
     */
    private function encode_before_state(HardeningChangeJournalEntry $entry): string
    {
        $json = json_encode($entry->before_state()->values(), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        if (!is_string($json)) {
            throw new PersistenceException(
                sprintf('Hardening journal entry "%s" before-state could not be encoded.', $entry->id()) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        if (strlen($json) > self::MAX_BEFORE_STATE_BYTES) {
            throw new PersistenceException(
                sprintf(
                    'Hardening journal entry "%s" before-state exceeds %d bytes.',
                    $entry->id(), // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    self::MAX_BEFORE_STATE_BYTES // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        return $json;
    }

    /**
     * Rebuild a domain entry from a stored row. Stored content is
     * untrusted: every field is revalidated, JSON shape and byte
     * size are checked, lifecycle combinations are re-enforced
     * through the entry factories, and any violation becomes a
     * PersistenceException — never a silently trusted object and
     * never mistaken absence.
     *
     * @param array<string,mixed> $row
     * @throws PersistenceException On any malformed content.
     */
    private static function hydrate(array $row): HardeningChangeJournalEntry
    {
        try {
            $id       = self::string_field($row, 'journal_id');
            $control  = self::string_field($row, 'control_id');
            $status   = HardeningJournalStatus::from_string(self::string_field($row, 'status'));
            $desired  = self::string_field($row, 'desired_state');
            $before   = self::decode_before_state($control, self::string_field($row, 'before_state_json'));
            $verify   = HardeningJournalVerification::from_string(self::string_field($row, 'verification'));
            $rollback = HardeningJournalRollback::from_string(self::string_field($row, 'rollback_status'));
            $audit    = self::audit_flag($row);
            $started  = self::parse_utc(self::string_field($row, 'started_at'), 'started_at');

            HardeningJournalId::assert_valid($id);
            Identifier::assert_valid($control, 'journal control identifier');

            $completed = self::optional_utc($row);

            if ($status->is_started()) {
                self::require_started_shape($verify, $rollback, $audit, $completed);

                return HardeningChangeJournalEntry::start($id, $control, $desired, $before, $started);
            }

            if ($completed === null) {
                throw new PersistenceException('Stored journal entry is completed without a completion instant.');
            }

            $started_entry = HardeningChangeJournalEntry::start($id, $control, $desired, $before, $started);

            switch ($status->value()) {
                case HardeningJournalStatus::APPLIED:
                    self::require_exact($verify->value(), HardeningJournalVerification::COMPLIANT, 'verification');
                    self::require_exact($rollback->value(), HardeningJournalRollback::NOT_REQUIRED, 'rollback_status');

                    return $started_entry->finalize_applied($completed, $audit);
                case HardeningJournalStatus::FAILED:
                    self::require_exact($verify->value(), HardeningJournalVerification::NOT_RUN, 'verification');
                    self::require_exact($rollback->value(), HardeningJournalRollback::NOT_ATTEMPTED, 'rollback_status');

                    return $started_entry->finalize_failed($completed, $audit);
                case HardeningJournalStatus::ROLLED_BACK:
                    self::require_exact($rollback->value(), HardeningJournalRollback::SUCCEEDED, 'rollback_status');

                    return $started_entry->finalize_rolled_back($verify, $completed, $audit);
                default:
                    self::require_exact($rollback->value(), HardeningJournalRollback::FAILED, 'rollback_status');

                    return $started_entry->finalize_rollback_failed($verify, $completed, $audit);
            }
        } catch (PersistenceException $e) {
            throw $e;
        } catch (\InvalidArgumentException $e) {
            throw new PersistenceException('Stored journal entry failed validation: ' . $e->getMessage()); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rethrow composing inner validation text; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        } catch (\LogicException $e) {
            throw new PersistenceException('Stored journal entry failed validation: ' . $e->getMessage()); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rethrow composing inner validation text; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }
    }

    /**
     * @param array<string,mixed> $row
     * @throws PersistenceException
     */
    private static function string_field(array $row, string $field): string
    {
        if (!isset($row[$field]) || !is_string($row[$field])) {
            throw new PersistenceException(
                sprintf('Stored journal entry has an invalid "%s" field.', $field) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        return $row[$field];
    }

    /**
     * @param array<string,mixed> $row
     * @throws PersistenceException
     */
    private static function audit_flag(array $row): bool
    {
        if (!array_key_exists('audit_recorded', $row)) {
            throw new PersistenceException('Stored journal entry has an invalid "audit_recorded" field.');
        }

        $flag = $row['audit_recorded'];

        if ($flag === true || $flag === 1 || $flag === '1') {
            return true;
        }

        if ($flag === false || $flag === 0 || $flag === '0') {
            return false;
        }

        throw new PersistenceException('Stored journal entry has an invalid "audit_recorded" field.');
    }

    /**
     * @throws PersistenceException
     */
    private static function parse_utc(string $value, string $field): \DateTimeImmutable
    {
        $parsed = \DateTimeImmutable::createFromFormat(self::DATETIME_FORMAT, $value, new \DateTimeZone('UTC'));

        if (!($parsed instanceof \DateTimeImmutable)) {
            throw new PersistenceException(
                sprintf('Stored journal entry has an invalid "%s" timestamp.', $field) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        return $parsed;
    }

    /**
     * @param array<string,mixed> $row
     * @throws PersistenceException
     */
    private static function optional_utc(array $row): ?\DateTimeImmutable
    {
        if (!array_key_exists('completed_at', $row) || $row['completed_at'] === null) {
            return null;
        }

        if (!is_string($row['completed_at'])) {
            throw new PersistenceException('Stored journal entry has an invalid "completed_at" timestamp.');
        }

        return self::parse_utc($row['completed_at'], 'completed_at');
    }

    /**
     * @throws PersistenceException
     */
    private static function require_started_shape(
        HardeningJournalVerification $verify,
        HardeningJournalRollback $rollback,
        bool $audit,
        ?\DateTimeImmutable $completed
    ): void {
        if ($verify->value() !== HardeningJournalVerification::NOT_RUN
            || $rollback->value() !== HardeningJournalRollback::NOT_ATTEMPTED
            || $audit
            || $completed !== null
        ) {
            throw new PersistenceException('Stored journal entry carries an impossible started combination.');
        }
    }

    /**
     * @throws PersistenceException
     */
    private static function require_exact(string $actual, string $expected, string $field): void
    {
        if ($actual !== $expected) {
            throw new PersistenceException(
                sprintf('Stored journal entry has an impossible "%s" combination.', $field) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }
    }

    /**
     * Decode and revalidate before-state JSON. Byte size is
     * checked first (stored bloat is corruption even when the
     * shape parses), then every key/value pair passes through
     * the domain constructor — nested structures fail there.
     *
     * @throws PersistenceException
     */
    private static function decode_before_state(string $control_id, string $json): HardeningBeforeState
    {
        if (strlen($json) > self::MAX_BEFORE_STATE_BYTES) {
            throw new PersistenceException('Stored journal entry before-state exceeds the byte ceiling.');
        }

        $decoded = json_decode($json, true);

        if (!is_array($decoded)) {
            throw new PersistenceException('Stored journal entry has an invalid before-state payload.');
        }

        try {
            return HardeningBeforeState::create($control_id, $decoded);
        } catch (\InvalidArgumentException $e) {
            throw new PersistenceException('Stored journal entry before-state failed validation: ' . $e->getMessage()); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rethrow composing inner validation text; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
        }
    }
}
