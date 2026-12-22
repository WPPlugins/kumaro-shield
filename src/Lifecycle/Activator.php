<?php

declare(strict_types=1);

namespace Kumaro\Shield\Lifecycle;

use Kumaro\Shield\Security\Abuse\AbuseStateSchema;
use Kumaro\Shield\Security\Abuse\AbuseStateSchemaInstaller;
use Kumaro\Shield\Security\Event\Persistence\PersistenceException;
use Kumaro\Shield\Security\Event\Persistence\SecurityEventSchemaInstaller;
use Kumaro\Shield\Security\Event\Persistence\WordPressDatabaseConnection;
use Kumaro\Shield\Security\Findings\FindingSchema;
use Kumaro\Shield\Security\Findings\FindingSchemaInstaller;
use Kumaro\Shield\Security\ScanScheduling\ScanRunSchema;
use Kumaro\Shield\Security\ScanScheduling\ScanRunSchemaInstaller;
use Kumaro\Shield\Security\Hardening\Journal\HardeningJournalSchema;
use Kumaro\Shield\Security\Hardening\Journal\HardeningJournalSchemaInstaller;
use Kumaro\Shield\Security\Hardening\ManualRemediation\HardeningManualRemediationSchema;
use Kumaro\Shield\Security\Hardening\ManualRemediation\HardeningManualRemediationSchemaInstaller;
use Kumaro\Shield\Security\Hardening\Review\HardeningRecoveryResolutionSchema;
use Kumaro\Shield\Security\Hardening\Review\HardeningRecoveryResolutionSchemaInstaller;
use Kumaro\Shield\Security\Runtime\PruneScheduler;

/**
 * Handles plugin activation (foundation checks + schema install).
 *
 * M1.1 activation performs prerequisite validation and records minimal
 * version metadata. It deliberately does NOT create database tables,
 * schedule cron jobs, perform HTTP requests, send telemetry, or contact
 * licensing servers.
 *
 * M2.2 adds exactly one responsibility: installing the security-event
 * table (idempotent, forward-only, never destructive) AFTER the
 * compatibility checks and BEFORE the version marker is written, so a
 * failed schema setup can never masquerade as a successful install.
 *
 * M4.4 adds the hardening change-journal table the same way, on its
 * own dedicated version marker so neither schema lifecycle can
 * break the other.
 *
 * M4.6 adds the recovery-resolution table the same way, on a
 * third dedicated version marker. Governance records share
 * the forensic preservation policy: deactivation and
 * uninstall never delete them.
 *
 * M4.7 adds the manual-remediation case table the same
 * way, on a fourth dedicated version marker. Tracking
 * records share the forensic preservation policy:
 * deactivation and uninstall never delete them.
 *
 * M5.9 adds the findings table the same way, on a fifth
 * dedicated version marker. Findings are durable reviewable
 * evidence — never verdicts — and share the forensic
 * preservation policy: deactivation and uninstall never
 * delete them, and no retention policy removes open
 * findings automatically.
 *
 * M5.10 adds the scan-run table the same way, on a sixth
 * dedicated version marker. Durable run state is what lets an
 * already-authorized scan continue safely across requests
 * (cursor, version, lease, counters — never source content).
 * Activation installs the table only: no scan starts on
 * activation, ever.
 *
 * M7.3 adds the abuse behavior-state table the same way, on
 * a seventh dedicated version marker. Bounded aggregation
 * state (counters, windows, expiry — never identities or
 * payloads) shares the forensic preservation policy, and
 * activation installs the table only: no M7 behavior is
 * enabled by schema presence, ever.
 *
 * Failure behavior: prerequisite checks run BEFORE any state is written.
 * When a requirement is unmet, activation aborts via wp_die() with a
 * clear administrator-facing message and the site is left in its
 * pre-activation state (nothing is partially initialized).
 */
final class Activator
{
    /**
     * Minimum supported PHP version.
     */
    public const MIN_PHP_VERSION = '8.3';

    /**
     * Minimum supported WordPress version.
     */
    public const MIN_WP_VERSION = '6.7';

    /**
     * Option holding the installed version marker.
     *
     * Stored with autoload disabled so normal requests never pay for it.
     */
    public const VERSION_OPTION = 'kumaro_shield_version';

    /**
     * Activation entry point, invoked by WordPress via register_activation_hook().
     */
    public static function activate(): void
    {
        $wp_version = isset($GLOBALS['wp_version']) && is_string($GLOBALS['wp_version'])
            ? $GLOBALS['wp_version']
            : '';

        $unmet = self::unmet_requirements(PHP_VERSION, $wp_version);

        if ($unmet !== []) {
            wp_die(
                esc_html(self::failure_message($unmet)),
                esc_html__('Kumaro Shield could not be activated', 'kumaro-shield'),
                ['back_link' => true]
            );
        }

        self::install_schema();
        self::ensure_retention_schedule();

        if (function_exists('add_option')) {
            add_option(self::VERSION_OPTION, KUMARO_SHIELD_VERSION, '', false);
        }
    }

    /**
     * Install the security-event schema (M2.2). Runs only during
     * activation — never on ordinary requests. Any failure aborts
     * activation before the version marker is written.
     */
    private static function install_schema(): void
    {
        $wpdb = isset($GLOBALS['wpdb']) && $GLOBALS['wpdb'] instanceof \wpdb
            ? $GLOBALS['wpdb']
            : null;

        if ($wpdb === null) {
            wp_die(
                esc_html__('Kumaro Shield could not be activated: the WordPress database is unavailable.', 'kumaro-shield'),
                esc_html__('Kumaro Shield could not be activated', 'kumaro-shield'),
                ['back_link' => true]
            );
        }

        $charset_collate = $wpdb->get_charset_collate();

        if ($charset_collate === '') {
            wp_die(
                esc_html__('Kumaro Shield could not be activated: the database character set is unavailable.', 'kumaro-shield'),
                esc_html__('Kumaro Shield could not be activated', 'kumaro-shield'),
                ['back_link' => true]
            );
        }

        try {
            $installer = new SecurityEventSchemaInstaller(new WordPressDatabaseConnection($wpdb));
            $installer->install($wpdb->prefix, $charset_collate);
        } catch (PersistenceException $e) {
            wp_die(
                esc_html(
                    sprintf(
                        // Translators: %s is a developer-facing database error.
                        __('Kumaro Shield could not be activated: security event storage setup failed (%s).', 'kumaro-shield'),
                        $e->getMessage()
                    )
                ),
                esc_html__('Kumaro Shield could not be activated', 'kumaro-shield'),
                ['back_link' => true]
            );
        }

        self::install_journal_schema($wpdb, $charset_collate);
        self::install_resolution_schema($wpdb, $charset_collate);
        self::install_manual_remediation_schema($wpdb, $charset_collate);
        self::install_findings_schema($wpdb, $charset_collate);
        self::install_scan_run_schema($wpdb, $charset_collate);
        self::install_abuse_state_schema($wpdb, $charset_collate);
    }

    /**
     * Install the hardening change-journal schema (M4.4). Same
     * activation-only discipline as the event schema, with its
     * own version marker. Any failure aborts activation before
     * the version marker is written.
     *
     * @param \wpdb $wpdb
     */
    private static function install_journal_schema($wpdb, string $charset_collate): void
    {
        $read_version = static function (): int {
            if (!function_exists('get_option')) {
                return 0;
            }

            $stored = get_option(HardeningJournalSchema::SCHEMA_OPTION, 0);

            return is_numeric($stored) ? (int) $stored : 0;
        };

        $write_version = static function (int $version): void {
            if (function_exists('update_option')) {
                update_option(HardeningJournalSchema::SCHEMA_OPTION, $version, false);
            }
        };

        try {
            $installer = new HardeningJournalSchemaInstaller(
                new WordPressDatabaseConnection($wpdb),
                $read_version,
                $write_version
            );
            $installer->install($wpdb->prefix, $charset_collate);
        } catch (PersistenceException $e) {
            wp_die(
                esc_html(
                    sprintf(
                        // Translators: %s is a developer-facing database error.
                        __('Kumaro Shield could not be activated: hardening journal storage setup failed (%s).', 'kumaro-shield'),
                        $e->getMessage()
                    )
                ),
                esc_html__('Kumaro Shield could not be activated', 'kumaro-shield'),
                ['back_link' => true]
            );
        }
    }

    /**
     * Install the recovery-resolution schema (M4.6). Same
     * activation-only discipline as the event and journal
     * schemas, with its own version marker. Any failure
     * aborts activation before the version marker is written.
     *
     * @param \wpdb $wpdb
     */
    private static function install_resolution_schema($wpdb, string $charset_collate): void
    {
        $read_version = static function (): int {
            if (!function_exists('get_option')) {
                return 0;
            }

            $stored = get_option(HardeningRecoveryResolutionSchema::SCHEMA_OPTION, 0);

            return is_numeric($stored) ? (int) $stored : 0;
        };

        $write_version = static function (int $version): void {
            if (function_exists('update_option')) {
                update_option(HardeningRecoveryResolutionSchema::SCHEMA_OPTION, $version, false);
            }
        };

        try {
            $installer = new HardeningRecoveryResolutionSchemaInstaller(
                new WordPressDatabaseConnection($wpdb),
                $read_version,
                $write_version
            );
            $installer->install($wpdb->prefix, $charset_collate);
        } catch (PersistenceException $e) {
            wp_die(
                esc_html(
                    sprintf(
                        // Translators: %s is a developer-facing database error.
                        __('Kumaro Shield could not be activated: recovery review storage setup failed (%s).', 'kumaro-shield'),
                        $e->getMessage()
                    )
                ),
                esc_html__('Kumaro Shield could not be activated', 'kumaro-shield'),
                ['back_link' => true]
            );
        }
    }

    /**
     * Install the manual-remediation case schema (M4.7). Same
     * activation-only discipline as the event, journal, and
     * resolution schemas, with its own version marker. Any
     * failure aborts activation before the version marker is
     * written.
     *
     * @param \wpdb $wpdb
     */
    private static function install_manual_remediation_schema($wpdb, string $charset_collate): void
    {
        $read_version = static function (): int {
            if (!function_exists('get_option')) {
                return 0;
            }

            $stored = get_option(HardeningManualRemediationSchema::SCHEMA_OPTION, 0);

            return is_numeric($stored) ? (int) $stored : 0;
        };

        $write_version = static function (int $version): void {
            if (function_exists('update_option')) {
                update_option(HardeningManualRemediationSchema::SCHEMA_OPTION, $version, false);
            }
        };

        try {
            $installer = new HardeningManualRemediationSchemaInstaller(
                new WordPressDatabaseConnection($wpdb),
                $read_version,
                $write_version
            );
            $installer->install($wpdb->prefix, $charset_collate);
        } catch (PersistenceException $e) {
            wp_die(
                esc_html(
                    sprintf(
                        // Translators: %s is a developer-facing database error.
                        __('Kumaro Shield could not be activated: manual remediation storage setup failed (%s).', 'kumaro-shield'),
                        $e->getMessage()
                    )
                ),
                esc_html__('Kumaro Shield could not be activated', 'kumaro-shield'),
                ['back_link' => true]
            );
        }
    }

    /**
     * Install the findings table (M5.9). Same activation-only
     * discipline as the event, journal, resolution, and manual
     * case schemas, with its own version marker. Any failure
     * aborts activation before the version marker is written.
     *
     * @param \wpdb $wpdb
     */
    private static function install_findings_schema($wpdb, string $charset_collate): void
    {
        $read_version = static function (): int {
            if (!function_exists('get_option')) {
                return 0;
            }

            $stored = get_option(FindingSchema::SCHEMA_OPTION, 0);

            return is_numeric($stored) ? (int) $stored : 0;
        };

        $write_version = static function (int $version): void {
            if (function_exists('update_option')) {
                update_option(FindingSchema::SCHEMA_OPTION, $version, false);
            }
        };

        try {
            $installer = new FindingSchemaInstaller(
                new WordPressDatabaseConnection($wpdb),
                $read_version,
                $write_version
            );
            $installer->install($wpdb->prefix, $charset_collate);
        } catch (PersistenceException $e) {
            wp_die(
                esc_html(
                    sprintf(
                        // Translators: %s is a developer-facing database error.
                        __('Kumaro Shield could not be activated: findings storage setup failed (%s).', 'kumaro-shield'),
                        $e->getMessage()
                    )
                ),
                esc_html__('Kumaro Shield could not be activated', 'kumaro-shield'),
                ['back_link' => true]
            );
        }
    }

    /**
     * Install the scan-run table (M5.10). Same activation-only
     * discipline as the event, journal, resolution, manual-case
     * and findings schemas, with its own version marker. Any
     * failure aborts activation before the version marker is
     * written. Installs storage only — activation never starts,
     * resumes, or schedules a scan.
     *
     * @param \wpdb $wpdb
     */
    private static function install_scan_run_schema($wpdb, string $charset_collate): void
    {
        $read_version = static function (): int {
            if (!function_exists('get_option')) {
                return 0;
            }

            $stored = get_option(ScanRunSchema::SCHEMA_OPTION, 0);

            return is_numeric($stored) ? (int) $stored : 0;
        };

        $write_version = static function (int $version): void {
            if (function_exists('update_option')) {
                update_option(ScanRunSchema::SCHEMA_OPTION, $version, false);
            }
        };

        try {
            $installer = new ScanRunSchemaInstaller(
                new WordPressDatabaseConnection($wpdb),
                $read_version,
                $write_version
            );
            $installer->install($wpdb->prefix, $charset_collate);
        } catch (PersistenceException $e) {
            wp_die(
                esc_html(
                    sprintf(
                        // Translators: %s is a developer-facing database error.
                        __('Kumaro Shield could not be activated: scan-run storage setup failed (%s).', 'kumaro-shield'),
                        $e->getMessage()
                    )
                ),
                esc_html__('Kumaro Shield could not be activated', 'kumaro-shield'),
                ['back_link' => true]
            );
        }
    }

    /**
     * Install the abuse behavior-state table (M7.3). Same
     * activation-only discipline as every earlier schema, with
     * its own version marker. Any failure aborts activation
     * before the version marker is written. Installs storage
     * only — schema presence enables no M7 behavior: nothing
     * constructs the store on the request path yet, so
     * existing installations gain an inert table on
     * reactivation and fresh installs gain an empty one.
     *
     * @param \wpdb $wpdb
     */
    private static function install_abuse_state_schema($wpdb, string $charset_collate): void
    {
        $read_version = static function (): int {
            if (!function_exists('get_option')) {
                return 0;
            }

            $stored = get_option(AbuseStateSchema::SCHEMA_OPTION, 0);

            return is_numeric($stored) ? (int) $stored : 0;
        };

        $write_version = static function (int $version): void {
            if (function_exists('update_option')) {
                update_option(AbuseStateSchema::SCHEMA_OPTION, $version, false);
            }
        };

        try {
            $installer = new AbuseStateSchemaInstaller(
                new WordPressDatabaseConnection($wpdb),
                $read_version,
                $write_version
            );
            $installer->install($wpdb->prefix, $charset_collate);
        } catch (PersistenceException $e) {
            wp_die(
                esc_html(
                    sprintf(
                        // Translators: %s is a developer-facing database error.
                        __('Kumaro Shield could not be activated: abuse behavior storage setup failed (%s).', 'kumaro-shield'),
                        $e->getMessage()
                    )
                ),
                esc_html__('Kumaro Shield could not be activated', 'kumaro-shield'),
                ['back_link' => true]
            );
        }
    }

    /**
     * Ensure the daily retention-pruning schedule exists (M2.3). Runs
     * only during activation, after successful schema installation —
     * never scheduled when setup failed. Duplicate-safe: an existing
     * schedule is detected, never stacked.
     */
    private static function ensure_retention_schedule(): void
    {
        if (!(new PruneScheduler())->ensure_scheduled()) {
            wp_die(
                esc_html__('Kumaro Shield could not be activated: scheduled retention pruning could not be set up.', 'kumaro-shield'),
                esc_html__('Kumaro Shield could not be activated', 'kumaro-shield'),
                ['back_link' => true]
            );
        }
    }

    public static function meets_php_requirement(string $current_version): bool
    {
        return version_compare($current_version, self::MIN_PHP_VERSION, '>=');
    }

    public static function meets_wp_requirement(string $current_version): bool
    {
        if (strlen($current_version) > 64
            || preg_match('/\A[0-9]+(?:\.[0-9]+){1,2}(?:-(?:alpha|beta|RC)[0-9]*(?:-[0-9]+)?)?\z/', $current_version) !== 1) {
            return false;
        }

        return version_compare($current_version, self::MIN_WP_VERSION, '>=');
    }

    /**
     * Collect human-readable descriptions of every unmet requirement.
     *
     * Pure logic (no WordPress calls, no I/O) so it is unit-testable.
     *
     * @return string[]
     */
    public static function unmet_requirements(string $php_version, string $wp_version): array
    {
        $unmet = [];

        if (! self::meets_php_requirement($php_version)) {
            $unmet[] = sprintf(
                'Kumaro Shield requires PHP %s or higher. Current version: %s.',
                self::MIN_PHP_VERSION,
                $php_version
            );
        }

        if (! self::meets_wp_requirement($wp_version)) {
            $unmet[] = sprintf(
                'Kumaro Shield requires WordPress %s or higher. Current version: %s.',
                self::MIN_WP_VERSION,
                $wp_version === '' ? 'unknown' : $wp_version
            );
        }

        return $unmet;
    }

    /**
     * Combine unmet-requirement descriptions into one message.
     *
     * @param string[] $unmet
     */
    public static function failure_message(array $unmet): string
    {
        return implode(' ', $unmet);
    }
}
