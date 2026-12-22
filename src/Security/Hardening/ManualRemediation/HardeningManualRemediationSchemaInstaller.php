<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\ManualRemediation;

use Kumaro\Shield\Security\Event\Persistence\DatabaseConnection;
use Kumaro\Shield\Security\Event\Persistence\PersistenceException;

/**
 * Explicit manual-remediation schema installer (M4.7 tracking).
 *
 * Mirrors the M2.2/M4.4/M4.6 installer discipline on a
 * dedicated version marker: installs v1 when the stored
 * marker is older, then records the marker. A newer stored
 * marker (downgrade) is left untouched. Runs only from
 * activation — never on ordinary requests, never on cron,
 * never implicitly. The marker is written ONLY after the
 * DDL succeeds.
 *
 * WordPress option access is a required injected seam
 * (callers in the lifecycle layer supply it), so this
 * subsystem contains no option reads or writes of its own.
 */
final class HardeningManualRemediationSchemaInstaller
{
    /**
     * @var DatabaseConnection
     */
    private $connection;

    /**
     * @var callable Reads the stored schema version (0 when unset): (): int.
     */
    private $read_version;

    /**
     * @var callable Persists the schema version: (int): void.
     */
    private $write_version;

    /**
     * @param callable $read_version (): int.
     * @param callable $write_version (int): void.
     */
    public function __construct(
        DatabaseConnection $connection,
        callable $read_version,
        callable $write_version
    ) {
        $this->connection    = $connection;
        $this->read_version  = $read_version;
        $this->write_version = $write_version;
    }

    /**
     * Bring manual-remediation storage to the current schema version.
     *
     * @throws PersistenceException When the database write fails.
     */
    public function install(string $prefix, string $charset_collate): void
    {
        $installed = call_user_func($this->read_version);

        if (!is_int($installed)) {
            $installed = 0;
        }

        if ($installed >= HardeningManualRemediationSchema::SCHEMA_VERSION) {
            return;
        }

        $table = HardeningManualRemediationSchema::table_name($prefix);
        $this->connection->execute(HardeningManualRemediationSchema::create_table_sql($table, $charset_collate), []);

        call_user_func($this->write_version, HardeningManualRemediationSchema::SCHEMA_VERSION);
    }
}
