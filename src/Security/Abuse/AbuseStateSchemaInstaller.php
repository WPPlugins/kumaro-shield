<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

use Kumaro\Shield\Security\Event\Persistence\DatabaseConnection;
use Kumaro\Shield\Security\Event\Persistence\PersistenceException;

/**
 * Explicit abuse-state schema installer/upgrader (M7.3).
 *
 * Same forward-only discipline as the event/journal/
 * resolution/manual-case/findings/scan-run installers:
 * installs schema v1 when the stored marker is older, then
 * records the marker. A newer stored marker (downgrade
 * scenario) is left untouched. Runs only from activation:
 * never on ordinary requests, never on cron, never
 * implicitly. The version marker is written ONLY after the
 * DDL succeeds, so a failed install can never masquerade as
 * current. WordPress option access is injected for
 * testability; production defaults use get_option()/
 * update_option() with autoload disabled.
 */
final class AbuseStateSchemaInstaller
{
    /**
     * @var DatabaseConnection
     */
    private $connection;

    /**
     * @var callable
     */
    private $read_version;

    /**
     * @var callable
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

            $stored = get_option(AbuseStateSchema::SCHEMA_OPTION, 0);

            return is_numeric($stored) ? (int) $stored : 0;
        };

        $this->write_version = $write_version ?? static function (int $version): void {
            if (function_exists('update_option')) {
                update_option(AbuseStateSchema::SCHEMA_OPTION, $version, false);
            }
        };
    }

    /**
     * @throws PersistenceException When the database write fails.
     */
    public function install(string $prefix, string $charset_collate): void
    {
        $installed = call_user_func($this->read_version);

        if (!is_int($installed)) {
            $installed = 0;
        }

        if ($installed >= AbuseStateSchema::SCHEMA_VERSION) {
            return;
        }

        $table = AbuseStateSchema::table_name($prefix);
        $this->connection->execute(AbuseStateSchema::create_table_sql($table, $charset_collate), []);

        call_user_func($this->write_version, AbuseStateSchema::SCHEMA_VERSION);
    }
}
