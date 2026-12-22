<?php
/**
 * Plugin Name:       Kumaro Shield
 * Description:       Modular WordPress security toolkit for account protection, request monitoring, abuse diagnostics, and guided hardening.
 * Version:           1.1.0
 * Requires at least: 6.7
 * Requires PHP:      8.3
 * Author:            Kumaro
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       kumaro-shield
 *
 * M1.1 — Plugin Bootstrap & Trusted Core Foundation.
 * This file only establishes constants, autoloading, lifecycle hooks and
 * deferred initialization. It contains no security-module logic.
 *
 * Initialization order:
 *   1. This file loads (WordPress includes it).
 *   2. Compatibility is checked before constants or dependencies load.
 *      Supported environments then establish foundational constants.
 *   3. The Composer autoloader loads (with safe failure handling).
 *   4. Activation/deactivation hooks are registered (callbacks stay idle
 *      until WordPress invokes them).
 *   5. The Plugin coordinator boots on the `plugins_loaded` hook — never
 *      at file-include time.
 *
 * @package Kumaro\Shield
 */

declare(strict_types=1);

use Kumaro\Shield\Security\AbuseRuntime\AbuseWordPressIntegration;
use Kumaro\Shield\Authorization\WordPressAuthorization;
use Kumaro\Shield\Lifecycle\Activator;
use Kumaro\Shield\Lifecycle\Deactivator;
use Kumaro\Shield\Module\ModuleRegistrar;
use Kumaro\Shield\Module\ModuleRegistry;
use Kumaro\Shield\Plugin;
use Kumaro\Shield\Security\Authentication\AuthenticationModuleProvider;
use Kumaro\Shield\Security\Authentication\Admin\AuthenticationProtectionSettingsPage;
use Kumaro\Shield\Security\Event\Persistence\PersistenceException;
use Kumaro\Shield\Security\Event\Persistence\WordPressDatabaseConnection;
use Kumaro\Shield\Security\Findings\FindingSchema;
use Kumaro\Shield\Security\Hardening\Admin\HardeningAdminActionHandler;
use Kumaro\Shield\Security\Hardening\Admin\HardeningAdminViewService;
use Kumaro\Shield\Security\Hardening\Credentials\ApplicationPasswordCredentialDiscovery;
use Kumaro\Shield\Security\Hardening\Execution\ApplicationPasswordsHardeningAdapter;
use Kumaro\Shield\Security\Hardening\Execution\LoginErrorDisclosureHardeningAdapter;
use Kumaro\Shield\Security\Hardening\Execution\HardeningExecutionController;
use Kumaro\Shield\Security\Hardening\Execution\HardeningPilotExecutionFactory;
use Kumaro\Shield\Security\Hardening\Execution\SecurityEventExecutionAuditRecorder;
use Kumaro\Shield\Security\Hardening\Execution\AuthenticatedXmlRpcHardeningAdapter;
use Kumaro\Shield\Security\Hardening\HardeningCatalog;
use Kumaro\Shield\Security\Hardening\Journal\FixedDayJournalRetentionPolicy;
use Kumaro\Shield\Security\Hardening\Journal\HardeningJournalStatePolicy;
use Kumaro\Shield\Security\Hardening\Journal\HardeningJournalPruner;
use Kumaro\Shield\Security\Hardening\Journal\HardeningJournalSchema;
use Kumaro\Shield\Security\Hardening\Journal\WordPressHardeningChangeJournalRepository;
use Kumaro\Shield\Security\Hardening\ManualRemediation\HardeningManualRemediationSchema;
use Kumaro\Shield\Security\Hardening\ManualRemediation\WordPressHardeningManualRemediationRepository;
use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryCatalog;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationCatalog;
use Kumaro\Shield\Security\Hardening\Review\HardeningRecoveryResolutionSchema;
use Kumaro\Shield\Security\Hardening\Review\WordPressHardeningRecoveryResolutionRepository;
use Kumaro\Shield\Security\Runtime\SecurityRuntime;
use Kumaro\Shield\Security\Runtime\SecurityRuntimeFactory;
use Kumaro\Shield\Security\Scanner\Admin\ScanAdminController;
use Kumaro\Shield\Security\Scanner\Admin\ScanAdminViewService;
use Kumaro\Shield\Security\Scanner\Component\WordPressComponentDiscovery;
use Kumaro\Shield\Security\Scanner\Composition\ScanBatchObserver;
use Kumaro\Shield\Security\Scanner\Composition\ScanCompositionRoot;
use Kumaro\Shield\Security\Scanner\Filesystem\NativeFilesystemReader;
use Kumaro\Shield\Security\WafRuntime\WafWordPressIntegration;
use Kumaro\Shield\Security\Scanner\Filesystem\ScanRoot;
use Kumaro\Shield\Security\Scanner\Filesystem\ZoneResolver;
use Kumaro\Shield\Security\Scanner\Inventory\ScanBudget;
use Kumaro\Shield\Security\Scanner\Reference\CachingHttpClient;
use Kumaro\Shield\Security\Scanner\Reference\WordPressCoreIdentity;
use Kumaro\Shield\Security\Scanner\Reference\WordPressHttpClient;
use Kumaro\Shield\Security\Scanner\Run\ScanContinuationService;
use Kumaro\Shield\Security\Scanner\Run\ScanRunner;
use Kumaro\Shield\Security\Scanner\Run\SystemClock;
use Kumaro\Shield\Security\ScanScheduling\ScanLifecycleEventSink;
use Kumaro\Shield\Security\ScanScheduling\WordPressScanProgressStore;
use Kumaro\Shield\Security\ScanScheduling\ScanRunSchema;
use Kumaro\Shield\Security\ScanScheduling\ScanSchedulingAuditRecorder;
use Kumaro\Shield\Security\ScanScheduling\WordPressCronContinuationScheduler;
use Kumaro\Shield\Security\ScanScheduling\WordPressScanRunRepository;

// 1. Direct-access protection.
if (! defined('ABSPATH')) {
    exit;
}

// Shared Guideline 11 gate for Kumaro Shield administrative notices
// (CORR-01 R01). Dependency-free and PHP 7.4-parseable: callable
// before the autoloader exists, defined at most once.
if (! function_exists('kumaro_shield_admin_notice_permitted')) {
    /**
     * Whether a Kumaro Shield admin notice may render on this request.
     *
     * Notices stay visible only where an authorized site manager can
     * act on them: the dashboard, the plugins screens (site and
     * network), and this plugin's own screens. Security-critical
     * conditions are never concealed: the gate only scopes and
     * authorizes display, and every notice reappears while its
     * condition persists (dismissal is per page load; nothing is
     * permanently acknowledged).
     *
     * @param string $capability 'activate_plugins' (also admits network
     *                           plugin managers) or 'manage_options'.
     */
    function kumaro_shield_admin_notice_permitted(string $capability): bool
    {
        if ((defined('WP_CLI') && WP_CLI)
            || (defined('REST_REQUEST') && REST_REQUEST)
            || (defined('DOING_CRON') && DOING_CRON)) {
            return false;
        }

        if ($capability === 'activate_plugins') {
            if (!current_user_can('activate_plugins') && !current_user_can('manage_network_plugins')) {
                return false;
            }
        } elseif (!current_user_can('manage_options')) {
            return false;
        }

        if (!function_exists('get_current_screen')) {
            // Fail visible only when the screen API itself is
            // unavailable (never in wp-admin at notice time).
            return true;
        }

        $screen = get_current_screen();

        if (!($screen instanceof \WP_Screen)) {
            return false;
        }

        $screen_id = $screen->id;

        return $screen_id === 'dashboard'
            || $screen_id === 'dashboard-network'
            || $screen_id === 'plugins'
            || $screen_id === 'plugins-network'
            || strpos($screen_id, 'kumaro-shield') !== false;
    }
}

// Dependency-free suspension. Keep this entry file parseable on PHP 7.4+.
$kumaro_shield_suspend = static function (string $message): void {
    $reject_activation = static function () use ($message): void {
        // wp_die() dispatches a filterable handler, which may return. Keep
        // that boundary callable-typed so the fallback remains reachable.
        /**
         * @param callable(string,string,array{response:int,back_link:bool}):void $handler
         * @param array{response:int,back_link:bool} $args
         */
        $invoke_wp_die = static function (
            callable $handler,
            string $die_message,
            string $title,
            array $args
        ): void {
            $handler($die_message, $title, $args);
        };
        $invoke_wp_die(
            'wp_die',
            esc_html($message),
            esc_html__('Kumaro Shield could not be activated', 'kumaro-shield'),
            ['response' => 400, 'back_link' => true]
        );
        exit(1); // Also fail if a custom wp_die handler returns.
    };
    register_activation_hook(__FILE__, $reject_activation);

    // Silent activation skips activation hooks. Block only a newly added
    // entry for this plugin, before core persists either active-plugin list.
    $plugin = plugin_basename(__FILE__);
    add_filter('pre_update_option_active_plugins', static function ($value, $old_value) use ($plugin, $reject_activation) {
        if (is_array($value) && in_array($plugin, $value, true)
            && (!is_array($old_value) || !in_array($plugin, $old_value, true))) {
            $reject_activation();
        }
        return $value;
    }, 10, 2);
    add_filter('pre_update_site_option_active_sitewide_plugins', static function ($value, $old_value) use ($plugin, $reject_activation) {
        if (is_array($value) && array_key_exists($plugin, $value)
            && (!is_array($old_value) || !array_key_exists($plugin, $old_value))) {
            $reject_activation();
        }
        return $value;
    }, 10, 2);

    $notice = static function () use ($message): void {
        static $shown = false;
        if ($shown || !kumaro_shield_admin_notice_permitted('activate_plugins')) {
            return;
        }
        $shown = true;
        echo '<div class="notice notice-error is-dismissible"><p>' . esc_html($message) . '</p></div>';
    };
    add_action('admin_notices', $notice);
    add_action('network_admin_notices', $notice);

    // First inclusion during sandbox activation must also reject silent
    // activation, which may have validated the still-legacy header already.
    if (defined('WP_SANDBOX_SCRAPING') && WP_SANDBOX_SCRAPING) {
        $reject_activation();
    }
};
$kumaro_shield_wp_version = isset($GLOBALS['wp_version']) && is_string($GLOBALS['wp_version'])
    ? $GLOBALS['wp_version'] : '';
if (version_compare(PHP_VERSION, '8.3', '<')
    || strlen($kumaro_shield_wp_version) > 64
    || preg_match('/\A[0-9]+(?:\.[0-9]+){1,2}(?:-(?:alpha|beta|RC)[0-9]*(?:-[0-9]+)?)?\z/', $kumaro_shield_wp_version) !== 1
    || version_compare($kumaro_shield_wp_version, '6.7', '<')) {
    $kumaro_shield_suspend('Kumaro Shield protections are unavailable. PHP 8.3 or higher and WordPress 6.7 or higher are required. Upgrade the environment or restore an approved compatible plugin release.');
    unset($kumaro_shield_suspend, $kumaro_shield_wp_version);
    return;
}
unset($kumaro_shield_wp_version);

// 2. Foundational constants. Defined defensively so the bootstrap file can
// never fatal if it is (unexpectedly) evaluated more than once.
if (! defined('KUMARO_SHIELD_VERSION')) {
    define('KUMARO_SHIELD_VERSION', '1.1.0');
}

if (! defined('KUMARO_SHIELD_FILE')) {
    define('KUMARO_SHIELD_FILE', __FILE__);
}

if (! defined('KUMARO_SHIELD_DIR')) {
    define('KUMARO_SHIELD_DIR', plugin_dir_path(__FILE__));
}

if (! defined('KUMARO_SHIELD_URL')) {
    define('KUMARO_SHIELD_URL', plugin_dir_url(__FILE__));
}

if (! defined('KUMARO_SHIELD_BASENAME')) {
    define('KUMARO_SHIELD_BASENAME', plugin_basename(__FILE__));
}

// 3. Composer autoloader. Fail safely (admin notice) instead of producing
// an uncontrolled fatal when the autoloader is unexpectedly unavailable.
$kumaro_shield_autoload = __DIR__ . '/vendor/autoload.php';

if (! is_readable($kumaro_shield_autoload)) {
    $kumaro_shield_suspend('Kumaro Shield protections are unavailable because its autoloader is missing. Reinstall an approved complete plugin release.');
    unset($kumaro_shield_autoload, $kumaro_shield_suspend);
    return;
}

require $kumaro_shield_autoload;
unset($kumaro_shield_autoload, $kumaro_shield_suspend);

// 4. Lifecycle hooks. Registration only — no work happens here.
register_activation_hook(__FILE__, [Activator::class, 'activate']);
register_deactivation_hook(__FILE__, [Deactivator::class, 'deactivate']);

// 5. Deferred initialization on `plugins_loaded`. The static flag makes
// duplicate booting deterministic and impossible, even if this file is
// reached more than once or hooks fire unexpectedly.
//
// Production boot flow:
//   construct registry + security runtime (dispatcher with the
//   persistence listener already registered first)
//     → trusted providers register modules via the `kumaro_shield_register_modules`
//       action (fires exactly once, before boot; receives the narrow
//       registrar plus the shared runtime — never raw internals)
//     → construct Plugin with the registry
//     → Plugin::boot() boots modules once, in registration order.
//
// Registration is trusted-code-only: callbacks provide already-constructed
// modules, never class names, paths, or user-controlled values.
// Ordinary boot performs zero event queries: composition allocates
// objects only, and providers dispatch nothing until real detectors
// exist in a later milestone.
//
// M3.1: the built-in authentication provider registers first
// (deterministic order), then external providers via the action.
// Without a security runtime (no database — impossible in a healthy
// WordPress runtime) the detector is NOT registered: a detector that
// cannot record events must never pretend to observe. An admin-only
// notice reports the degraded telemetry instead.
if (! function_exists('kumaro_shield_boot')) {
    /**
     * Boot the Kumaro Shield coordinator exactly once.
     */
    function kumaro_shield_boot(): void
    {
        static $booted = false;

        if ($booted) {
            return;
        }

        $booted = true;

        $registry  = new ModuleRegistry();
        $registrar = new ModuleRegistrar($registry);
        $runtime   = kumaro_shield_compose_runtime();

        if ($runtime !== null) {
            $registrar->register_runtime_provider(new AuthenticationModuleProvider(), $runtime);
        } elseif (function_exists('add_action')) {
            add_action(
                'admin_notices',
                static function (): void {
                    static $shown = false;
                    if ($shown || !kumaro_shield_admin_notice_permitted('manage_options')) {
                        return;
                    }
                    $shown = true;
                    echo '<div class="notice notice-error is-dismissible"><p>'
                        . esc_html__('Kumaro Shield security telemetry is unavailable: the WordPress database could not be reached. No security events are being recorded.', 'kumaro-shield')
                        . '</p></div>';
                }
            );
        }

        if (function_exists('do_action')) {
            do_action('kumaro_shield_register_modules', $registrar, $runtime);
        }

        // M3.3 administration surface (Settings → Kumaro Shield).
        // Bounded settings UI only; boot is a hook registration with
        // zero queries, safe outside wp-admin (no-ops without WP).
        // M3.4: the read-only status view receives the current site's
        // event repository (null when the runtime is unavailable, in
        // which case activity shows as temporarily unavailable).
        // M4.8: the hardening operations view receives composed
        // read-only view plus governance action handling (null when
        // the runtime is unavailable, in which case the operations
        // section is skipped). Only the approved M4.6 review and
        // M4.7 tracking controllers are composed here.
        // M4.9: the single pilot execution path is composed lazily
        // through a factory closure (null without a runtime). The
        // closure runs only for an explicit pilot submission after
        // capability checks — never on page views, normal loads,
        // cron, or public requests — and always with the mandatory
        // durable journal. Stored pilot policy (the
        // authenticated-XML-RPC disabling flag) is re-applied
        // from its option on every load so the hardened state
        // persists across requests. The single option read is
        // object-cache/alloptions-backed in WordPress, so no
        // extra query is expected on warm requests.
        // M4.12: the second automatic control (Application
        // Password authentication) follows the same shape — a
        // credential-aware, multisite-blocked execution path plus
        // one bounded option read with one fixed filter
        // re-applied on every load. Credential discovery never
        // runs on frontend requests.
        // M4.15: the third automatic control (generic login
        // failure messages) follows the same shape — a
        // multisite-blocked execution path plus one bounded
        // option read with one fixed filter re-applied on every
        // load.
        $status_repository = $runtime !== null ? $runtime->repository() : null;
        $hardening_admin   = kumaro_shield_compose_hardening_admin($runtime);
        $hardening_view    = $hardening_admin[0];
        $scan_admin        = kumaro_shield_compose_scan_admin();
        (new AuthenticationProtectionSettingsPage(
            null,
            null,
            null,
            null,
            $status_repository,
            null,
            $hardening_view,
            $hardening_admin[1],
            null,
            $hardening_view !== null ? [$hardening_view, 'pilot_display'] : null,
            $hardening_view !== null ? [$hardening_view, 'application_passwords_display'] : null,
            $hardening_view !== null ? [$hardening_view, 'login_error_disclosure_display'] : null,
            $scan_admin[0],
            $scan_admin[1],
            null
        ))->boot();

        AuthenticatedXmlRpcHardeningAdapter::ensure_stored_disabling();
        ApplicationPasswordsHardeningAdapter::ensure_stored_disabling();
        LoginErrorDisclosureHardeningAdapter::ensure_stored_generic();

        // M6.5 monitor-only WAF runtime (single parse_request hook).
        // Registration only: no evaluation happens here, in CLI,
        // during activation, or on include — only when WordPress
        // fires parse_request on an HTTP request. Without a
        // security runtime (no database) the hook still registers
        // but evaluates nothing (fail-open degraded telemetry).
        WafWordPressIntegration::register($runtime !== null ? $runtime->dispatcher() : null);

        // M7.8 monitor-only abuse intelligence (single shutdown hook).
        // Registration only: no observation happens here, in CLI,
        // during activation, or on include — only when WordPress
        // fires shutdown on an HTTP request, after routing resolved
        // and the response status became real. Without a security
        // runtime (no database) the hook still registers but
        // evaluates nothing (fail-open degraded telemetry). The
        // dispatcher may be null (same degraded path); $wpdb may
        // be absent outside a full WordPress runtime (same path).
        $m7_wpdb = (isset($GLOBALS['wpdb']) && $GLOBALS['wpdb'] instanceof \wpdb)
            ? $GLOBALS['wpdb']
            : null;

        AbuseWordPressIntegration::register(
            $runtime !== null ? $runtime->dispatcher() : null,
            $m7_wpdb
        );

        (new Plugin(KUMARO_SHIELD_VERSION, KUMARO_SHIELD_FILE, $registry))->boot();
    }
}

if (! function_exists('kumaro_shield_compose_runtime')) {
    /**
     * Compose the shared security runtime, or null outside a full
     * WordPress runtime (no database available). Null is passed
     * through to registration explicitly — never a partial pipeline.
     */
    function kumaro_shield_compose_runtime(): ?SecurityRuntime
    {
        $wpdb = (isset($GLOBALS['wpdb']) && $GLOBALS['wpdb'] instanceof \wpdb)
            ? $GLOBALS['wpdb']
            : null;

        if ($wpdb === null) {
            return null;
        }

        return SecurityRuntimeFactory::create(
            new WordPressDatabaseConnection($wpdb),
            SecurityRuntimeFactory::table_name($wpdb->prefix)
        );
    }
}

if (! function_exists('kumaro_shield_compose_hardening_admin')) {
    /**
     * Compose the hardening operations admin collaborators, or nulls
     * outside a full WordPress runtime. Read-model composition plus
     * the two approved governance controllers (M4.6 review, M4.7
     * tracking) only. The M4.9 pilot execution graph (executor,
     * pilot adapter, mandatory journal, controller) is composed
     * lazily through a factory closure handed to the action
     * handler: the closure runs only for an explicit pilot
     * submission after capability checks, never on page views or
     * public requests. Composition allocates objects only;
     * zero queries happen here. Nulls are passed through explicitly
     * so the settings page skips the operations view instead of
     * rendering partial administration.
     *
     * @return array{0:?HardeningAdminViewService,1:?HardeningAdminActionHandler}
     */
    function kumaro_shield_compose_hardening_admin(?SecurityRuntime $runtime): array
    {
        $wpdb = (isset($GLOBALS['wpdb']) && $GLOBALS['wpdb'] instanceof \wpdb)
            ? $GLOBALS['wpdb']
            : null;

        if ($wpdb === null || $runtime === null) {
            return [null, null];
        }

        try {
            $connection  = new WordPressDatabaseConnection($wpdb);
            $prefix      = $wpdb->prefix;
            $journal     = new WordPressHardeningChangeJournalRepository(
                $connection,
                HardeningJournalSchema::table_name($prefix)
            );
            $analysis    = HardeningRecoveryCatalog::create_service($journal);
            $resolutions = new WordPressHardeningRecoveryResolutionRepository(
                $connection,
                HardeningRecoveryResolutionSchema::table_name($prefix)
            );
            $cases       = new WordPressHardeningManualRemediationRepository(
                $connection,
                HardeningManualRemediationSchema::table_name($prefix)
            );

            // WP2-A (KSS-OD-FP-01 D3): recovery-review and manual
            // case MANAGEMENT are Pro-exclusive — no review/case
            // services or controllers are composed here. Free
            // keeps the resolution/case repositories (read-only
            // history evidence) and both tables (data continuity);
            // the Pro add-on composes its own workflow services
            // over these shared Free persistence classes.
            $authorization = new WordPressAuthorization();

            // Lazy automatic execution: nothing here assesses, writes
            // a journal, mutates, or audits. The graph is built only
            // when an automatic submission arrives, with the mandatory
            // pilot journal policy, and fails closed to null. The
            // submitted control identifier selects the matching
            // controller: the XML-RPC pilot path, or the
            // credential-aware, multisite-blocked Application
            // Password path.
            $pilot_factory = static function (?string $control_id = null) use ($wpdb, $runtime): ?HardeningExecutionController {
                try {
                    $journal = new WordPressHardeningChangeJournalRepository(
                        new WordPressDatabaseConnection($wpdb),
                        HardeningJournalSchema::table_name($wpdb->prefix),
                        HardeningJournalStatePolicy::pilot_defaults()
                    );

                    if ($control_id === ApplicationPasswordsHardeningAdapter::CONTROL_ID) {
                        return HardeningPilotExecutionFactory::create_application_passwords_controller(
                            new WordPressAuthorization(),
                            HardeningCatalog::create_service(),
                            HardeningRemediationCatalog::planning_service(),
                            HardeningPilotExecutionFactory::create_application_passwords_adapter(),
                            new SecurityEventExecutionAuditRecorder($runtime->dispatcher()),
                            $journal,
                            static function () {
                                return ApplicationPasswordCredentialDiscovery::default()->assess();
                            },
                            static function () {
                                if (!function_exists('get_option')) {
                                    return null;
                                }

                                return get_option(
                                    ApplicationPasswordsHardeningAdapter::OPTION_NAME,
                                    null
                                );
                            },
                            static function (): bool {
                                if (!function_exists('is_multisite')) {
                                    return false;
                                }

                                return (bool) is_multisite();
                            }
                        );
                    }

                    if ($control_id === LoginErrorDisclosureHardeningAdapter::CONTROL_ID) {
                        return HardeningPilotExecutionFactory::create_login_error_disclosure_controller(
                            new WordPressAuthorization(),
                            HardeningCatalog::create_service(),
                            HardeningRemediationCatalog::planning_service(),
                            HardeningPilotExecutionFactory::create_login_error_disclosure_adapter(),
                            new SecurityEventExecutionAuditRecorder($runtime->dispatcher()),
                            $journal,
                            static function () {
                                if (!function_exists('get_option')) {
                                    return null;
                                }

                                return get_option(
                                    LoginErrorDisclosureHardeningAdapter::OPTION_NAME,
                                    null
                                );
                            },
                            static function (): bool {
                                if (!function_exists('is_multisite')) {
                                    return false;
                                }

                                return (bool) is_multisite();
                            }
                        );
                    }

                    return HardeningPilotExecutionFactory::create_controller(
                        new WordPressAuthorization(),
                        HardeningCatalog::create_service(),
                        HardeningRemediationCatalog::planning_service(),
                        HardeningPilotExecutionFactory::create_adapter(),
                        new SecurityEventExecutionAuditRecorder($runtime->dispatcher()),
                        $journal
                    );
                } catch (\Throwable $e) {
                    return null;
                }
            };

            $view = new HardeningAdminViewService(
                $authorization,
                HardeningCatalog::create_service(),
                HardeningRemediationCatalog::planning_service(),
                $journal,
                $analysis,
                $resolutions,
                $cases,
                $runtime->repository(),
                static function () {
                    if (!function_exists('get_option')) {
                        return null;
                    }

                    return get_option(
                        AuthenticatedXmlRpcHardeningAdapter::OPTION_NAME,
                        null
                    );
                },
                static function () {
                    if (!function_exists('get_option')) {
                        return null;
                    }

                    return get_option(
                        ApplicationPasswordsHardeningAdapter::OPTION_NAME,
                        null
                    );
                },
                static function () {
                    return ApplicationPasswordCredentialDiscovery::default()->assess();
                },
                static function (): bool {
                    if (!function_exists('is_multisite')) {
                        return false;
                    }

                    return (bool) is_multisite();
                },
                static function () {
                    if (!function_exists('get_option')) {
                        return null;
                    }

                    return get_option(
                        LoginErrorDisclosureHardeningAdapter::OPTION_NAME,
                        null
                    );
                }
            );
            $actions = new HardeningAdminActionHandler(
                $authorization,
                $pilot_factory
            );

            return [$view, $actions];
        } catch (\Throwable $e) {
            return [null, null];
        }
    }
}

if (! function_exists('kumaro_shield_run_security_prune')) {
    /**
     * Cron callback for scheduled retention pruning (internal
     * operational hook — not extension surface, not an event bus).
     * Builds only the retention pipelines (never boots modules),
     * prunes security events and then hardening journal records,
     * and returns. Failures are recorded generically to the
     * error log: never wp_die() in cron, never recursive events,
     * never secrets.
     */
    function kumaro_shield_run_security_prune(): void
    {
        $wpdb = (isset($GLOBALS['wpdb']) && $GLOBALS['wpdb'] instanceof \wpdb)
            ? $GLOBALS['wpdb']
            : null;

        if ($wpdb === null) {
            return;
        }

        try {
            SecurityRuntimeFactory::create_pruner(
                new WordPressDatabaseConnection($wpdb),
                SecurityRuntimeFactory::table_name($wpdb->prefix)
            )->prune();
        } catch (PersistenceException $e) {
            error_log('Kumaro Shield: scheduled security event pruning failed.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; never displayed or persisted); scheduled-prune/continuation failures must stay visible in production.
        }

        try {
            (new HardeningJournalPruner(
                new WordPressHardeningChangeJournalRepository(
                    new WordPressDatabaseConnection($wpdb),
                    HardeningJournalSchema::table_name($wpdb->prefix)
                ),
                new FixedDayJournalRetentionPolicy()
            ))->prune();
        } catch (PersistenceException $e) {
            error_log('Kumaro Shield: scheduled hardening journal pruning failed.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; never displayed or persisted); scheduled-prune/continuation failures must stay visible in production.
        }
    }
}

add_action('plugins_loaded', 'kumaro_shield_boot');
add_action('kumaro_shield_prune_security_events', 'kumaro_shield_run_security_prune');

// M5.10 scan continuation (orchestration only — never scanner truth).
// Registration only: ordinary boot performs zero scan work (no
// content reads, no batches). The callback below runs exclusively
// on this narrowly scoped hook with a run identifier argument,
// executes at most one bounded batch, and schedules the next link
// while the run stays paused. Timing is approximate and
// traffic-dependent (WordPress Cron is best-effort); server cron
// or WP-CLI may drive the same service boundary via
// kumaro_shield_resume_paused_scans() instead.
add_action('kumaro_shield_continue_scan', 'kumaro_shield_continue_scan');

if (! function_exists('kumaro_shield_compose_scan_root')) {
    /**
     * Compose the WP1-A scan composition root, or null outside a
     * full WordPress runtime (no database, no authorized scan
     * root, or no component inventory). Composition allocates
     * objects only — zero queries, zero HTTP, zero scan work.
     * Null is passed through explicitly so admin, cron, and
     * server-cron triggers degrade to a safe no-op instead of
     * a partial pipeline.
     *
     * Component discovery needs the WordPress plugin API, which
     * is admin-only by default: it is loaded here (side-effect
     * free function definitions) so cron and server-cron batches
     * verify components identically to admin-triggered scans.
     */
    function kumaro_shield_compose_scan_root(): ?ScanCompositionRoot
    {
        $wpdb = (isset($GLOBALS['wpdb']) && $GLOBALS['wpdb'] instanceof \wpdb)
            ? $GLOBALS['wpdb']
            : null;

        if ($wpdb === null) {
            return null;
        }

        if (!function_exists('get_plugins') && defined('ABSPATH')) {
            $abspath = ABSPATH;

            if (is_string($abspath) && $abspath !== '') {
                $plugin_api = $abspath . 'wp-admin/includes/plugin.php';

                if (is_readable($plugin_api)) {
                    require_once $plugin_api;
                }
            }
        }

        try {
            $root = ScanRoot::from_abspath();
        } catch (\Throwable $e) {
            return null;
        }

        try {
            $connection = new WordPressDatabaseConnection($wpdb);
            $clock      = new SystemClock();
            $runtime    = kumaro_shield_compose_runtime();

            return new ScanCompositionRoot(
                $connection,
                FindingSchema::table_name($wpdb->prefix),
                ScanRunSchema::table_name($wpdb->prefix),
                $root,
                new NativeFilesystemReader(),
                ScanBudget::defaults(),
                $clock,
                new WordPressAuthorization(),
                $runtime !== null ? $runtime->dispatcher() : null,
                new CachingHttpClient(
                    new WordPressHttpClient(),
                    static function (string $name) {
                        return function_exists('get_transient') ? get_transient($name) : false;
                    },
                    static function (string $name, $value, int $ttl): bool {
                        if (!function_exists('set_transient')) {
                            return false;
                        }

                        return set_transient($name, $value, $ttl) !== false;
                    }
                ),
                kumaro_shield_core_identity(),
                new WordPressComponentDiscovery(
                    kumaro_shield_string_constant('WP_PLUGIN_DIR'),
                    kumaro_shield_string_constant('WPMU_PLUGIN_DIR'),
                    kumaro_shield_string_constant('WP_CONTENT_DIR')
                )
            );
        } catch (\Throwable $e) {
            return null;
        }
    }
}

if (! function_exists('kumaro_shield_string_constant')) {
    /**
     * Read a string-valued WordPress path constant defensively:
     * non-string or missing values degrade to '' so directory
     * validation downstream fails closed.
     */
    function kumaro_shield_string_constant(string $name): string
    {
        if (!defined($name)) {
            return '';
        }

        $value = constant($name);

        return is_string($value) ? $value : '';
    }
}

if (! function_exists('kumaro_shield_core_identity')) {
    /**
     * Current WordPress core identity for checksum references, or
     * null when the version or locale is unreadable — core
     * integrity then skips honestly with an unsupported status.
     */
    function kumaro_shield_core_identity(): ?WordPressCoreIdentity
    {
        $version = isset($GLOBALS['wp_version']) && is_string($GLOBALS['wp_version'])
            ? $GLOBALS['wp_version']
            : '';
        $locale  = function_exists('get_locale') ? (string) get_locale() : '';

        try {
            return WordPressCoreIdentity::create($version, $locale);
        } catch (\Throwable $e) {
            return null;
        }
    }
}

if (! function_exists('kumaro_shield_scan_audit_sink')) {
    /**
     * Scan lifecycle audit sink: durable scan.* security events
     * through the shared pipeline when available, with an
     * error_log fallback that never throws and never loses the
     * lifecycle signal.
     */
    function kumaro_shield_scan_audit_sink(ScanCompositionRoot $composition): callable
    {
        $runtime = kumaro_shield_compose_runtime();

        if ($runtime === null) {
            return static function (string $event, string $run_id, string $reason): void {
                error_log('Kumaro Shield: scan lifecycle ' . $event . '.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic; $event carries only the closed scan.* vocabulary (ScanSchedulingAuditRecorder drops anything outside ScanAuditEvents::is_valid before this sink runs), never request/user data.
            };
        }

        $sink = new ScanLifecycleEventSink(
            $runtime->dispatcher(),
            static function (string $run_id) use ($composition) {
                try {
                    return $composition->scan_repository()->get($run_id);
                } catch (\Throwable $e) {
                    return null;
                }
            }
        );

        return static function (string $event, string $run_id, string $reason) use ($sink): void {
            try {
                $sink($event, $run_id, $reason);
            } catch (\Throwable $e) {
                error_log('Kumaro Shield: scan lifecycle ' . $event . '.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic; $event carries only the closed scan.* vocabulary (ScanSchedulingAuditRecorder drops anything outside ScanAuditEvents::is_valid before this sink runs), never request/user data.
            }
        };
    }
}

if (! function_exists('kumaro_shield_compose_scan_admin')) {
    /**
     * Compose the scan administration collaborators (POST
     * controller + read-model service), or nulls outside a full
     * WordPress runtime. Composition allocates objects only —
     * zero queries. Nulls are passed through explicitly so the
     * settings page skips the scan section instead of rendering
     * partial administration.
     *
     * @return array{0:ScanAdminController|null,1:ScanAdminViewService|null}
     */
    function kumaro_shield_compose_scan_admin(): array
    {
        $composition = kumaro_shield_compose_scan_root();

        if ($composition === null) {
            return [null, null];
        }

        try {
            $runs     = $composition->scan_repository();
            $recorder = new ScanSchedulingAuditRecorder(
                kumaro_shield_scan_audit_sink($composition)
            );

            $progress_store = new WordPressScanProgressStore();

            $controller = new ScanAdminController(
                new WordPressAuthorization(),
                $composition->start_service(),
                $composition->runner(),
                $runs,
                new WordPressCronContinuationScheduler(),
                $composition->finding_service(),
                static function (): int {
                    if (!function_exists('wp_get_current_user')) {
                        return 0;
                    }

                    $id = (int) wp_get_current_user()->ID;

                    return $id > 0 ? $id : 0;
                },
                $progress_store,
                new SystemClock(),
                [$recorder, 'record']
            );

            $view = new ScanAdminViewService(
                $runs,
                $progress_store,
                $composition->finding_service()
            );

            return [$controller, $view];
        } catch (\Throwable $e) {
            return [null, null];
        }
    }
}

if (! function_exists('kumaro_shield_compose_continuation_service')) {
    /**
     * Compose the scan-continuation service graph, or null outside
     * a full WordPress runtime (no database or no authorized scan
     * root). Composition allocates objects only — zero queries,
     * zero scan work. Null is passed through explicitly so cron
     * and server-cron triggers degrade to a safe no-op instead of
     * a partial pipeline.
     *
     * WP1-A: every batch evaluates through a fresh composition
     * consumer (signature, heuristic, placement, and integrity
     * evidence recorded as findings), and the batch observer
     * persists progress plus completion hygiene.
     */
    function kumaro_shield_compose_continuation_service(): ?ScanContinuationService
    {
        $composition = kumaro_shield_compose_scan_root();

        if ($composition === null) {
            return null;
        }

        try {
            $runs     = $composition->scan_repository();
            $clock    = new SystemClock();
            $recorder = new ScanSchedulingAuditRecorder(
                kumaro_shield_scan_audit_sink($composition)
            );
            $observer = new ScanBatchObserver(
                $runs,
                $composition->finding_service(),
                new WordPressScanProgressStore(),
                $composition,
                $clock
            );

            return new ScanContinuationService(
                $composition->runner(),
                $runs,
                new WordPressCronContinuationScheduler(),
                $clock,
                [$recorder, 'record'],
                static function (string $run_id) use ($composition): callable {
                    $consumer = $composition->create_consumer($run_id);

                    return [$consumer, '__invoke'];
                },
                [$observer, '__invoke']
            );
        } catch (\Throwable $e) {
            return null;
        }
    }
}

if (! function_exists('kumaro_shield_continue_scan')) {
    /**
     * Cron callback for one scan-continuation event (internal
     * operational hook — not extension surface, not an event bus).
     * Validates nothing itself beyond carriage: the service
     * reloads authoritative run state, refuses terminal/cancelled
     * runs and live leases, runs at most one bounded batch, and
     * schedules the next link while paused. Failures are recorded
     * generically to the error log: never wp_die() in cron, never
     * raw database messages, never secrets.
     *
     * @param mixed $run_id Hook argument (validated by the service).
     */
    function kumaro_shield_continue_scan($run_id = null): void
    {
        if (!is_string($run_id) || $run_id === '') {
            return;
        }

        $service = kumaro_shield_compose_continuation_service();

        if ($service === null) {
            return;
        }

        try {
            $service->handle($run_id);
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: scheduled scan continuation failed.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; never displayed or persisted); scheduled-prune/continuation failures must stay visible in production.
        }
    }
}

if (! function_exists('kumaro_shield_resume_paused_scans')) {
    /**
     * Server-cron / WP-CLI compatible recovery boundary (M5.10).
     * Runs one bounded batch for each resumable paused scan, up
     * to $limit runs, through the same idempotent service path
     * as the cron callback — without depending on visitor
     * traffic and without shipping OS-specific scripts. Ships
     * as a callable boundary only (no WP-CLI command
     * registration, no automatic periodic schedule in M5.10).
     *
     * @return int Number of runs handled (0 when unavailable).
     */
    function kumaro_shield_resume_paused_scans(int $limit = 10): int
    {
        if ($limit < 1) {
            $limit = 1;
        }

        if ($limit > 25) {
            $limit = 25;
        }

        $service = kumaro_shield_compose_continuation_service();

        if ($service === null) {
            return 0;
        }

        try {
            return count($service->resume_pending($limit));
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: paused scan recovery failed.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; never displayed or persisted); scheduled-prune/continuation failures must stay visible in production.

            return 0;
        }
    }
}
