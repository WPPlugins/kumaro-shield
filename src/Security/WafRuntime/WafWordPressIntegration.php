<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\WafRuntime;

use Kumaro\Shield\Security\Authentication\ClientAddress;
use Kumaro\Shield\Security\Event\SecurityEventDispatcher;
use Kumaro\Shield\Security\Firewall\RoleClass;
use Kumaro\Shield\Security\Firewall\RouteClass;
use Kumaro\Shield\Security\Firewall\ShadowPolicy;
use Kumaro\Shield\Security\Firewall\SuperglobalRequestAdapter;
use Kumaro\Shield\Security\Firewall\WafRuleRegistry;
use Kumaro\Shield\Security\Firewall\WordpressContext;

/**
 * Single WordPress integration point for monitor-mode WAF (M6.5).
 *
 * Exactly one production hook: parse_request. That is the
 * earliest point where authenticated user state, canonical
 * route signals, and full request views coexist, so it is the
 * only place monitor evaluation runs. Earlier hooks would
 * decide without route context (the top false-positive
 * driver); later hooks risk committed output.
 *
 * Safety properties:
 * - one evaluation per request (static guard also blocks
 *   re-entry when event persistence triggers WP activity);
 * - disabled constant short-circuits before any work;
 * - CLI never evaluates through this path;
 * - every failure fails open with a bounded log line;
 * - the callback never mutates the request, the WP object,
 *   globals, or the response.
 *
 * A normal plugin cannot see traffic before PHP and
 * WordPress start executing (TLS, SAPI parsing, and any
 * upstream proxy or cache run first). This integration
 * therefore claims in-application classification only —
 * never server-level or pre-bootstrap protection.
 */
final class WafWordPressIntegration
{
    /**
     * Production hook. Single and narrow by design.
     */
    public const HOOK = 'parse_request';

    /**
     * @var bool Static one-run guard (per request; PHP statics reset each request).
     */
    private static $handled = false;

    /**
     * @var bool Hook registration guard (per request).
     */
    private static $registered = false;

    /**
     * @var SecurityEventDispatcher|null Dispatcher captured at registration.
     */
    private static $dispatcher;

    /**
     * @var int Evaluations actually performed through this path (tests only).
     */
    private static $evaluations = 0;

    /**
     * @var bool|null Test-only disable override; null means consult the constant.
     */
    private static $test_disable_override;

    /**
     * @var bool|null Test-only CLI override; null means detect the SAPI.
     */
    private static $test_cli_override;

    /**
     * @var int Successful register() transitions (0|1 by guard; tests only).
     */
    private static $registration_calls = 0;

    /**
     * @var bool|null In-request WAF observation presence captured
     *     after a successful evaluation. Null when no evaluation
     *     ran this request (M6 absent, disabled, CLI, failure).
     *     Narrow M7.8 seam: presence only — severities and
     *     categories stay inside M6, so M7 can never upgrade weak
     *     WAF evidence into corroboration.
     */
    private static $last_observation_present;

    /**
     * @var ShadowPolicy|null Shadow simulation contract captured at
     *     registration. Null (the production default) keeps shadow
     *     evaluation off even when the hook fires.
     */
    private static $shadow_policy;

    /**
     * @var WafRuleRegistry|null Shadow rule source captured at
     *     registration. Null reuses the main registry inside the
     *     runtime (whose rules are all monitor-only, so shadow
     *     stays silent without an explicit rule source).
     */
    private static $shadow_registry;

    private function __construct()
    {
    }

    /**
     * Register the single production hook. Idempotent: calling
     * twice registers once. Safe without WordPress (no-op when
     * hook registration is unavailable) and safe in CLI, tests,
     * or activation contexts (registration only — never
     * evaluation).
     *
     * The optional shadow contract stays null unless explicitly
     * injected (controlled local/test configuration only — no
     * administrator setting exists). Production boot passes
     * nothing, so shadow simulation is off by default.
     */
    public static function register(
        ?SecurityEventDispatcher $dispatcher = null,
        ?ShadowPolicy $shadow_policy = null,
        ?WafRuleRegistry $shadow_registry = null
    ): void {
        if (self::$registered) {
            return;
        }

        self::$registered = true;
        self::$dispatcher = $dispatcher;
        self::$shadow_policy = $shadow_policy;
        self::$shadow_registry = $shadow_registry;
        self::$registration_calls = 1;

        if (!function_exists('add_action')) {
            return;
        }

        add_action(self::HOOK, [self::class, 'handle_parse_request']);
    }

    /**
     * WordPress parse_request callback. Reads the resolved WP
     * object, never writes it. Never throws past WordPress.
     *
     * @param mixed $wp Resolved WP object (read-only; shape is not assumed).
     */
    public static function handle_parse_request($wp = null): void
    {
        if (self::$handled) {
            return;
        }

        self::$handled = true;

        if (self::is_disabled()) {
            return;
        }

        if (self::is_cli()) {
            return;
        }

        $dispatcher = self::$dispatcher;

        if (!($dispatcher instanceof SecurityEventDispatcher)) {
            return;
        }

        try {
            $identity  = self::resolve_identity();
            $wordpress = self::build_wordpress_context();

            $adapter = new SuperglobalRequestAdapter();
            $env     = $adapter->snapshot_env($identity, $wordpress, null, null, null);

            $override       = self::detect_route_override($wp);
            $surface_inputs = $adapter->snapshot_surface_inputs($env);

            if (self::$shadow_policy !== null && self::$shadow_policy->is_enabled()) {
                $runtime = WafRuntimeFactory::create_with_shadow(
                    $dispatcher,
                    self::$shadow_policy,
                    self::$shadow_registry
                );
            } else {
                $runtime = WafRuntimeFactory::create($dispatcher);
            }

            $waf_result = $runtime->handle_request($env, $surface_inputs, $override);

            self::$last_observation_present = $waf_result->observation_count() > 0;

            self::$evaluations++;
        } catch (\Throwable $failure) {
            unset($failure);

            error_log('Kumaro Shield: WAF monitor evaluation failed; request unaffected.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; exception unset, request unaffected); WAF monitor failures fail open visibly, never silently.
        }
    }

    /**
     * Emergency recovery: literal boolean true only. Any other
     * value (including truthy strings or integers) keeps the
     * monitor running so ambiguous configuration can never
     * silently disable telemetry.
     */
    public static function is_disabled(): bool
    {
        if (self::$test_disable_override !== null) {
            return self::$test_disable_override;
        }

        return defined('KUMARO_SHIELD_DISABLE_WAF') && KUMARO_SHIELD_DISABLE_WAF === true;
    }

    /**
     * Test-only disable seam. Null restores constant-based behavior.
     */
    public static function set_test_disable_override(?bool $disabled): void
    {
        self::$test_disable_override = $disabled;
    }

    /**
     * CLI produces no HTTP telemetry through this path.
     */
    public static function is_cli(): bool
    {
        if (self::$test_cli_override !== null) {
            return self::$test_cli_override;
        }

        if (defined('WP_CLI') && (bool) constant('WP_CLI')) {
            return true;
        }

        if (function_exists('php_sapi_name') && php_sapi_name() === 'cli') {
            return true;
        }

        return false;
    }

    /**
     * Test-only CLI seam. Null restores SAPI-based detection.
     */
    public static function set_test_cli_override(?bool $is_cli): void
    {
        self::$test_cli_override = $is_cli;
    }

    public static function is_registered(): bool
    {
        return self::$registered;
    }

    public static function registration_count(): int
    {
        return self::$registration_calls;
    }

    public static function evaluation_count(): int
    {
        return self::$evaluations;
    }

    public static function was_handled(): bool
    {
        return self::$handled;
    }

    /**
     * Reset static guards for tests. Production never calls this;
     * PHP resets statics naturally on every HTTP request.
     */
    public static function reset_for_tests(): void
    {
        self::$handled               = false;
        self::$registered            = false;
        self::$dispatcher            = null;
        self::$shadow_policy         = null;
        self::$shadow_registry       = null;
        self::$evaluations           = 0;
        self::$test_disable_override = null;
        self::$test_cli_override     = null;
        self::$registration_calls    = 0;
        self::$last_observation_present = null;
    }

    public static function shadow_enabled(): bool
    {
        return self::$shadow_policy !== null && self::$shadow_policy->is_enabled();
    }

    /**
     * Narrow M7.8 seam: bounded in-request WAF summary for M7
     * consumption (presence only), or null when no evaluation
     * ran this request. Read-only; M7 must not rerun evaluation
     * and cannot learn severities, categories, or values here.
     *
     * @return array{observation_present:bool}|null
     */
    public static function last_observation_summary(): ?array
    {
        if (self::$last_observation_present === null) {
            return null;
        }

        return ['observation_present' => self::$last_observation_present];
    }

    /**
     * Direct REMOTE_ADDR identity through the M3 resolver with
     * its safest configuration (no forwarded-header trust).
     * Spoofed forwarding data is ignored by construction;
     * ambiguity yields the unknown sentinel, which policy
     * never treats as suspicion.
     *
     * @return string Canonical IP or unknown.
     */
    private static function resolve_identity(): string
    {
        try {
            return (new ClientAddress())->resolve();
        } catch (\Throwable $failure) {
            unset($failure);

            return 'unknown';
        }
    }

    /**
     * Coarse authentication context only: logged-in flag, role
     * band, site ID. No names, emails, capabilities, or tokens.
     * WordPress accessors are authoritative here; unexpected
     * shapes fall back to anonymous through the outer guard
     * plus the coercing factories below.
     */
    private static function build_wordpress_context(): WordpressContext
    {
        try {
            $authenticated = function_exists('is_user_logged_in')
                ? (bool) is_user_logged_in()
                : false;

            $roles = [];

            if ($authenticated && function_exists('wp_get_current_user')) {
                $roles = array_values(wp_get_current_user()->roles);
            }

            $site_id = function_exists('get_current_blog_id') ? get_current_blog_id() : 0;

            $band = RoleClass::from_wordpress_roles($roles, $authenticated);

            return WordpressContext::from_scalars($authenticated, $band, $site_id);
        } catch (\Throwable $failure) {
            unset($failure);

            return WordpressContext::anonymous(0);
        }
    }

    /**
     * Refine the factory base classification with resolved WP
     * signals available at parse_request. Returns null when no
     * explicit signal applies so the runtime keeps its base
     * class (which already covers script names, paths, and
     * loopback). Never returns webhook: that class requires
     * explicit trusted-registration metadata, never inference.
     *
     * @param mixed $wp Resolved WP object (untrusted shape).
     */
    private static function detect_route_override($wp): ?string
    {
        try {
            if (function_exists('wp_doing_ajax') && wp_doing_ajax()) {
                return RouteClass::AJAX;
            }

            if (is_object($wp) || is_array($wp)) {
                $vars = is_object($wp) && isset($wp->query_vars) ? $wp->query_vars : (is_array($wp) && isset($wp['query_vars']) ? $wp['query_vars'] : null);

                if (is_array($vars) && isset($vars['rest_route']) && is_string($vars['rest_route']) && $vars['rest_route'] !== '') {
                    return RouteClass::REST;
                }
            }

            if (defined('REST_REQUEST') && (bool) constant('REST_REQUEST')) {
                return RouteClass::REST;
            }

            if (function_exists('wp_doing_cron') && wp_doing_cron()) {
                return RouteClass::CRON;
            }

            if (function_exists('is_admin') && is_admin()) {
                return RouteClass::WP_ADMIN;
            }
        } catch (\Throwable $failure) {
            unset($failure);
        }

        return null;
    }
}
