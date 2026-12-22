<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Event\Persistence;

/**
 * Explicit schema installer/upgrader (M2.2 foundation).
 *
 * Small and forward-only by design — not a migration framework:
 * installs schema v1 when the stored marker is older, then records
 * the marker. A newer stored marker (downgrade scenario) is left
 * untouched. Runs only from activation: never on ordinary requests,
 * never on cron, never implicitly.
 *
 * Failure semantics: the version marker is written ONLY after the
 * DDL succeeds, so a failed install can never masquerade as current.
 * WordPress option access is injected for testability; production
 * defaults use get_option()/update_option() (autoload disabled).
 */
final class SecurityEventSchemaInstaller
{
    /**
     * @var DatabaseConnection
     */
    private $connection;

    /**
     * @var callable Reads the stored schema version (0 when unset).
     */
    private $read_version;

    /**
     * @var callable Persists the schema version.
     */
    private $write_version;

    /**
     * @param callable|null $read_version (): int.
     * @param callable|null $write_version (int): void.
     */
    public function __construct(
        DatabaseConnection $connection,
        ?callable $read_version = null,
        ?callable $write_version = null
    ) {
        $this->connection = $connection;

        $this->read_version = $read_version ?? static function (): int {
            if (!function_exists('get_option')) {
                return 0;
            }

            $stored = get_option(SecurityEventSchema::SCHEMA_OPTION, 0);

            return is_numeric($stored) ? (int) $stored : 0;
        };

        $this->write_version = $write_version ?? static function (int $version): void {
            if (function_exists('update_option')) {
                update_option(SecurityEventSchema::SCHEMA_OPTION, $version, false);
            }
        };
    }

    /**
     * Bring storage to the current schema version.
     *
     * @throws PersistenceException When the database write fails.
     */
    public function install(string $prefix, string $charset_collate): void
    {
        $installed = call_user_func($this->read_version);

        if (!is_int($installed)) {
            $installed = 0;
        }

        if ($installed >= SecurityEventSchema::SCHEMA_VERSION) {
            return;
        }

        $table = SecurityEventSchema::table_name($prefix);
        $this->connection->execute(SecurityEventSchema::create_table_sql($table, $charset_collate), []);

        call_user_func($this->write_version, SecurityEventSchema::SCHEMA_VERSION);
    }
}
