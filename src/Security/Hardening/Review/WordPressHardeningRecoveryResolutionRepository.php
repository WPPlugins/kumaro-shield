<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Review;

use Kumaro\Shield\Security\Event\Persistence\DatabaseConnection;
use Kumaro\Shield\Security\Event\Persistence\PersistenceException;
use Kumaro\Shield\Security\Hardening\Journal\HardeningJournalId;
use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryClassification;
use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryEligibility;
use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryExplanation;
use Kumaro\Shield\Support\Identifier;

/**
 * WordPress-backed resolution repository (M4.6 governance).
 *
 * Explicit field mapping only — never PHP serialization,
 * never arbitrary updates or deletes. All variable values
 * travel as bound parameters against fixed, backticked
 * identifiers; the table name is trusted composition
 * (prefix + fixed suffix) supplied at construction. Stored
 * rows are untrusted: every field is revalidated on read,
 * and any violation becomes a PersistenceException — never
 * silently trusted governance state.
 *
 * The UNIQUE journal constraint is authoritative for the
 * one-resolution rule: a duplicate insert fails loudly so
 * the review service can re-read and distinguish an
 * identical retry from a conflicting decision instead of
 * overwriting history.
 */
final class WordPressHardeningRecoveryResolutionRepository implements HardeningRecoveryResolutionRepository
{
    /**
     * Hard ceiling for recent() listings.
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
            throw new \InvalidArgumentException('Recovery resolution repository requires a table name.');
        }

        $this->connection = $connection;
        $this->table      = $table;
    }

    /**
     * @throws PersistenceException On storage failure or corrupt rows.
     */
    public function find_for_journal(string $journal_id): ?HardeningRecoveryResolution
    {
        HardeningJournalId::assert_valid($journal_id);

        $row = $this->connection->fetch_one(
            'SELECT `resolution_id`, `journal_id`, `control_id`, `disposition`,'
            . ' `analysis_classification`, `analysis_eligibility`, `analysis_explanation`,'
            . ' `analysis_fingerprint`, `reviewed_at`, `created_at`'
            . ' FROM `' . $this->table . '` WHERE `journal_id` = %s',
            [$journal_id]
        );

        if ($row === null) {
            return null;
        }

        return self::hydrate($row);
    }

    /**
     * @return HardeningRecoveryResolution[]
     * @throws \InvalidArgumentException On out-of-range limits.
     * @throws PersistenceException On storage failure or corrupt rows.
     */
    public function recent(int $limit): array
    {
        if ($limit < 1 || $limit > self::MAX_RECENT_LIMIT) {
            throw new \InvalidArgumentException(
                sprintf('Resolution listing limit must be between 1 and %d.', self::MAX_RECENT_LIMIT) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        $rows = $this->connection->fetch_all(
            'SELECT `resolution_id`, `journal_id`, `control_id`, `disposition`,'
            . ' `analysis_classification`, `analysis_eligibility`, `analysis_explanation`,'
            . ' `analysis_fingerprint`, `reviewed_at`, `created_at`'
            . ' FROM `' . $this->table . '` ORDER BY `reviewed_at` DESC, `id` DESC LIMIT %d',
            [$limit]
        );

        $resolutions = [];

        foreach ($rows as $row) {
            $resolutions[] = self::hydrate($row);
        }

        return $resolutions;
    }

    /**
     * Rebuild a domain resolution from a stored row. Stored
     * content is untrusted: every field is revalidated and
     * any violation becomes a PersistenceException — never a
     * silently trusted object and never mistaken absence.
     *
     * @param array<string,mixed> $row
     * @throws PersistenceException On any malformed content.
     */
    private static function hydrate(array $row): HardeningRecoveryResolution
    {
        try {
            $resolution_id = self::string_field($row, 'resolution_id');
            $journal_id    = self::string_field($row, 'journal_id');
            $control_id    = self::string_field($row, 'control_id');
            $disposition   = HardeningRecoveryDisposition::from_string(self::string_field($row, 'disposition'));
            $classification = HardeningRecoveryClassification::from_string(self::string_field($row, 'analysis_classification'));
            $eligibility   = HardeningRecoveryEligibility::from_string(self::string_field($row, 'analysis_eligibility'));
            $explanation   = HardeningRecoveryExplanation::from_string(self::string_field($row, 'analysis_explanation'));
            $fingerprint   = self::string_field($row, 'analysis_fingerprint');
            $reviewed_at   = self::parse_utc(self::string_field($row, 'reviewed_at'), 'reviewed_at');
            $created_at    = self::parse_utc(self::string_field($row, 'created_at'), 'created_at');

            HardeningRecoveryResolutionId::assert_valid($resolution_id);
            HardeningJournalId::assert_valid($journal_id);
            Identifier::assert_valid($control_id, 'recovery resolution control identifier');
            HardeningRecoveryAnalysisFingerprint::assert_valid($fingerprint);

            return HardeningRecoveryResolution::create(
                $resolution_id,
                $journal_id,
                $control_id,
                $disposition,
                $classification,
                $eligibility,
                $explanation,
                $fingerprint,
                $reviewed_at,
                $created_at
            );
        } catch (PersistenceException $e) {
            throw $e;
        } catch (\InvalidArgumentException $e) {
            throw new PersistenceException('Stored recovery resolution failed validation: ' . $e->getMessage()); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rethrow composing inner validation text; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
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
                sprintf('Stored recovery resolution has an invalid "%s" field.', $field) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        return $row[$field];
    }

    /**
     * @throws PersistenceException
     */
    private static function parse_utc(string $value, string $field): \DateTimeImmutable
    {
        $parsed = \DateTimeImmutable::createFromFormat(self::DATETIME_FORMAT, $value, new \DateTimeZone('UTC'));

        if (!($parsed instanceof \DateTimeImmutable)) {
            throw new PersistenceException(
                sprintf('Stored recovery resolution has an invalid "%s" timestamp.', $field) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        return $parsed;
    }
}
