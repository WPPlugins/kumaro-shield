<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\ManualRemediation;

use Kumaro\Shield\Security\Event\Persistence\DatabaseConnection;
use Kumaro\Shield\Security\Event\Persistence\PersistenceException;
use Kumaro\Shield\Support\Identifier;

/**
 * WordPress-backed manual-remediation repository (M4.7 tracking).
 *
 * Explicit field mapping only — never PHP serialization,
 * never arbitrary updates or deletes. All variable values
 * travel as bound parameters against fixed, backticked
 * identifiers; the table name is trusted composition
 * (prefix + fixed suffix) supplied at construction. Stored
 * rows are untrusted: every field is revalidated on read,
 * and any violation becomes a PersistenceException — never
 * silently trusted operational state.
 *
 * The UNIQUE resolution constraint is authoritative for the
 * one-case rule and the UNIQUE case constraint for
 * identity: a duplicate insert fails loudly so the service
 * can re-read and settle races instead of overwriting
 * history. Transitions are compare-and-swap: the UPDATE
 * matches both case identity and expected version, so a
 * concurrent winner makes the loser observe zero affected
 * rows (stale) instead of last-write-wins.
 */
final class WordPressHardeningManualRemediationRepository implements HardeningManualRemediationRepository
{
    /**
     * Hard ceiling for recent() and open_cases() listings.
     */
    public const MAX_RECENT_LIMIT = 100;

    /**
     * Canonical database datetime representation (always UTC).
     */
    public const DATETIME_FORMAT = 'Y-m-d H:i:s';

    /**
     * @var DatabaseConnection
     */
    private $connection;

    /**
     * @var string Fixed trusted table name.
     */
    private $table;

    /**
     * @throws \InvalidArgumentException On an empty table name.
     */
    public function __construct(DatabaseConnection $connection, string $table)
    {
        if ($table === '') {
            throw new \InvalidArgumentException('Manual remediation repository requires a table name.');
        }

        $this->connection = $connection;
        $this->table      = $table;
    }

    /**
     * @throws PersistenceException On storage failure or corrupt rows.
     */
    public function find_by_id(string $case_id): ?HardeningManualRemediationCase
    {
        HardeningManualRemediationCaseId::assert_valid($case_id);

        $row = $this->connection->fetch_one(
            'SELECT `case_id`, `resolution_id`, `journal_id`, `control_id`,'
            . ' `status`, `desired_state_code`, `verification_result`,'
            . ' `opened_at`, `updated_at`, `verified_at`, `version`'
            . ' FROM `' . $this->table . '` WHERE `case_id` = %s',
            [$case_id]
        );

        if ($row === null) {
            return null;
        }

        return self::hydrate($row);
    }

    /**
     * @throws PersistenceException On storage failure or corrupt rows.
     */
    public function find_for_resolution(string $resolution_id): ?HardeningManualRemediationCase
    {
        \Kumaro\Shield\Security\Hardening\Review\HardeningRecoveryResolutionId::assert_valid($resolution_id);

        $row = $this->connection->fetch_one(
            'SELECT `case_id`, `resolution_id`, `journal_id`, `control_id`,'
            . ' `status`, `desired_state_code`, `verification_result`,'
            . ' `opened_at`, `updated_at`, `verified_at`, `version`'
            . ' FROM `' . $this->table . '` WHERE `resolution_id` = %s',
            [$resolution_id]
        );

        if ($row === null) {
            return null;
        }

        return self::hydrate($row);
    }

    /**
     * @return HardeningManualRemediationCase[]
     * @throws \InvalidArgumentException On out-of-range limits.
     * @throws PersistenceException On storage failure or corrupt rows.
     */
    public function recent(int $limit): array
    {
        self::assert_limit($limit);

        $rows = $this->connection->fetch_all(
            'SELECT `case_id`, `resolution_id`, `journal_id`, `control_id`,'
            . ' `status`, `desired_state_code`, `verification_result`,'
            . ' `opened_at`, `updated_at`, `verified_at`, `version`'
            . ' FROM `' . $this->table . '` ORDER BY `updated_at` DESC, `id` DESC LIMIT %d',
            [$limit]
        );

        $cases = [];

        foreach ($rows as $row) {
            $cases[] = self::hydrate($row);
        }

        return $cases;
    }

    /**
     * @return HardeningManualRemediationCase[]
     * @throws \InvalidArgumentException On out-of-range limits.
     * @throws PersistenceException On storage failure or corrupt rows.
     */
    public function open_cases(int $limit): array
    {
        self::assert_limit($limit);

        $rows = $this->connection->fetch_all(
            'SELECT `case_id`, `resolution_id`, `journal_id`, `control_id`,'
            . ' `status`, `desired_state_code`, `verification_result`,'
            . ' `opened_at`, `updated_at`, `verified_at`, `version`'
            . ' FROM `' . $this->table . '` WHERE `status` IN (%s, %s)'
            . ' ORDER BY `updated_at` DESC, `id` DESC LIMIT %d',
            [
                HardeningManualRemediationStatus::OPEN,
                HardeningManualRemediationStatus::IN_PROGRESS,
                $limit,
            ]
        );

        $cases = [];

        foreach ($rows as $row) {
            $cases[] = self::hydrate($row);
        }

        return $cases;
    }

    /**
     * Rebuild a domain case from a stored row. Stored
     * content is untrusted: every field is revalidated and
     * any violation becomes a PersistenceException — never a
     * silently trusted object and never mistaken absence.
     *
     * @param array<string,mixed> $row
     * @throws PersistenceException On any malformed content.
     */
    private static function hydrate(array $row): HardeningManualRemediationCase
    {
        try {
            $case_id           = self::string_field($row, 'case_id');
            $resolution_id     = self::string_field($row, 'resolution_id');
            $journal_id        = self::string_field($row, 'journal_id');
            $control_id        = self::string_field($row, 'control_id');
            $status            = HardeningManualRemediationStatus::from_string(self::string_field($row, 'status'));
            $desired           = self::string_field($row, 'desired_state_code');
            $verification      = HardeningManualVerificationResult::from_string(self::string_field($row, 'verification_result'));
            $opened_at         = self::parse_utc(self::string_field($row, 'opened_at'), 'opened_at');
            $updated_at        = self::parse_utc(self::string_field($row, 'updated_at'), 'updated_at');
            $verified_at       = self::parse_nullable_utc($row);
            $version           = self::version_field($row);

            HardeningManualRemediationCaseId::assert_valid($case_id);
            \Kumaro\Shield\Security\Hardening\Review\HardeningRecoveryResolutionId::assert_valid($resolution_id);
            \Kumaro\Shield\Security\Hardening\Journal\HardeningJournalId::assert_valid($journal_id);
            Identifier::assert_valid($control_id, 'manual remediation control identifier');

            return HardeningManualRemediationCase::reconstitute(
                $case_id,
                $resolution_id,
                $journal_id,
                $control_id,
                $status,
                $desired,
                $verification,
                $opened_at,
                $updated_at,
                $verified_at,
                $version
            );
        } catch (PersistenceException $e) {
            throw $e;
        } catch (\InvalidArgumentException $e) {
            throw new PersistenceException('Stored manual remediation case failed validation: ' . $e->getMessage()); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rethrow composing inner validation text; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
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
                sprintf('Stored manual remediation case has an invalid "%s" field.', $field) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        return $row[$field];
    }

    /**
     * @param array<string,mixed> $row
     * @throws PersistenceException
     */
    private static function version_field(array $row): int
    {
        if (!array_key_exists('version', $row)) {
            throw new PersistenceException(
                'Stored manual remediation case has an invalid "version" field.'
            );
        }

        $stored = $row['version'];

        if (is_int($stored)) {
            return $stored;
        }

        if (is_string($stored) && ctype_digit($stored)) {
            return (int) $stored;
        }

        throw new PersistenceException(
            'Stored manual remediation case has an invalid "version" field.'
        );
    }

    /**
     * @throws PersistenceException
     */
    private static function parse_utc(string $value, string $field): \DateTimeImmutable
    {
        $parsed = \DateTimeImmutable::createFromFormat(self::DATETIME_FORMAT, $value, new \DateTimeZone('UTC'));

        if (!($parsed instanceof \DateTimeImmutable)) {
            throw new PersistenceException(
                sprintf('Stored manual remediation case has an invalid "%s" timestamp.', $field) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        return $parsed;
    }

    /**
     * @param array<string,mixed> $row
     * @throws PersistenceException
     */
    private static function parse_nullable_utc(array $row): ?\DateTimeImmutable
    {
        if (!array_key_exists('verified_at', $row) || $row['verified_at'] === null) {
            return null;
        }

        if (!is_string($row['verified_at'])) {
            throw new PersistenceException(
                'Stored manual remediation case has an invalid "verified_at" timestamp.'
            );
        }

        return self::parse_utc($row['verified_at'], 'verified_at');
    }

    /**
     * @throws \InvalidArgumentException On out-of-range limits.
     */
    private static function assert_limit(int $limit): void
    {
        if ($limit < 1 || $limit > self::MAX_RECENT_LIMIT) {
            throw new \InvalidArgumentException(
                sprintf('Manual remediation listing limit must be between 1 and %d.', self::MAX_RECENT_LIMIT) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }
    }
}
