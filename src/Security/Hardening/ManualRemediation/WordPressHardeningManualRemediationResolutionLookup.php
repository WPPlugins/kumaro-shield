<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\ManualRemediation;

use Kumaro\Shield\Security\Event\Persistence\DatabaseConnection;
use Kumaro\Shield\Security\Event\Persistence\PersistenceException;
use Kumaro\Shield\Security\Hardening\Journal\HardeningJournalId;
use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryClassification;
use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryEligibility;
use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryExplanation;
use Kumaro\Shield\Security\Hardening\Review\HardeningRecoveryAnalysisFingerprint;
use Kumaro\Shield\Security\Hardening\Review\HardeningRecoveryDisposition;
use Kumaro\Shield\Security\Hardening\Review\HardeningRecoveryResolution;
use Kumaro\Shield\Security\Hardening\Review\HardeningRecoveryResolutionId;
use Kumaro\Shield\Support\Identifier;

/**
 * WordPress-backed M4.6 resolution lookup (M4.7 tracking).
 *
 * Read-only by construction: one SELECT against the M4.6
 * resolutions table, with the table name supplied at
 * construction as trusted composition (prefix + fixed M4.6
 * suffix). The variable resolution identity travels as a
 * bound parameter; stored rows are untrusted and every
 * field is revalidated on read, with any violation
 * becoming a PersistenceException. There is no write
 * method here at all, so case opening can resolve the
 * authoritative governance decision without any path that
 * could alter M4.6 records.
 */
final class WordPressHardeningManualRemediationResolutionLookup implements HardeningManualRemediationResolutionLookup
{
    /**
     * Canonical database datetime representation (always UTC).
     */
    public const DATETIME_FORMAT = 'Y-m-d H:i:s';

    /**
     * @var DatabaseConnection
     */
    private $connection;

    /**
     * @var string Fixed trusted M4.6 resolutions table name.
     */
    private $table;

    /**
     * @throws \InvalidArgumentException On an empty table name.
     */
    public function __construct(DatabaseConnection $connection, string $table)
    {
        if ($table === '') {
            throw new \InvalidArgumentException('Manual remediation resolution lookup requires a table name.');
        }

        $this->connection = $connection;
        $this->table      = $table;
    }

    /**
     * @throws \InvalidArgumentException When the resolution identity is malformed.
     * @throws PersistenceException On storage failure or corrupt rows.
     */
    public function find(string $resolution_id): ?HardeningRecoveryResolution
    {
        HardeningRecoveryResolutionId::assert_valid($resolution_id);

        $row = $this->connection->fetch_one(
            'SELECT `resolution_id`, `journal_id`, `control_id`, `disposition`,'
            . ' `analysis_classification`, `analysis_eligibility`, `analysis_explanation`,'
            . ' `analysis_fingerprint`, `reviewed_at`, `created_at`'
            . ' FROM `' . $this->table . '` WHERE `resolution_id` = %s',
            [$resolution_id]
        );

        if ($row === null) {
            return null;
        }

        return self::hydrate($row);
    }

    /**
     * Rebuild a domain resolution from a stored row under
     * the same validation rules as the M4.6 repository, so
     * corrupt governance state fails safely instead of
     * opening a case from untrusted data.
     *
     * @param array<string,mixed> $row
     * @throws PersistenceException On any malformed content.
     */
    private static function hydrate(array $row): HardeningRecoveryResolution
    {
        try {
            $resolution_id  = self::string_field($row, 'resolution_id');
            $journal_id     = self::string_field($row, 'journal_id');
            $control_id     = self::string_field($row, 'control_id');
            $disposition    = HardeningRecoveryDisposition::from_string(self::string_field($row, 'disposition'));
            $classification = HardeningRecoveryClassification::from_string(self::string_field($row, 'analysis_classification'));
            $eligibility    = HardeningRecoveryEligibility::from_string(self::string_field($row, 'analysis_eligibility'));
            $explanation    = HardeningRecoveryExplanation::from_string(self::string_field($row, 'analysis_explanation'));
            $fingerprint    = self::string_field($row, 'analysis_fingerprint');
            $reviewed_at    = self::parse_utc(self::string_field($row, 'reviewed_at'), 'reviewed_at');
            $created_at     = self::parse_utc(self::string_field($row, 'created_at'), 'created_at');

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
