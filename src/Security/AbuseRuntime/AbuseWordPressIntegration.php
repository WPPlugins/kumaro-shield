<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseRuntime;

use Kumaro\Shield\Security\Abuse\AbuseStateSchema;
use Kumaro\Shield\Security\Abuse\AbuseWindow;
use Kumaro\Shield\Security\Abuse\ActorIdentity;
use Kumaro\Shield\Security\Abuse\ActorKeyFactory;
use Kumaro\Shield\Security\Abuse\ActorKeySecretProvider;
use Kumaro\Shield\Security\Abuse\ExpectedAutomation;
use Kumaro\Shield\Security\Abuse\OutcomeClass;
use Kumaro\Shield\Security\Abuse\WordPressAbuseStateStore;
use Kumaro\Shield\Security\Abuse\WordPressActorKeySecretProvider;
use Kumaro\Shield\Security\Abuse\WordPressActorSiteScopeProvider;
use Kumaro\Shield\Security\Authentication\ClientAddress;
use Kumaro\Shield\Security\Authentication\AuthenticationProtectionConfiguration;
use Kumaro\Shield\Security\Authentication\LoginAbuseEvaluator;
use Kumaro\Shield\Security\Authentication\WordPressAuthenticationProtectionConfiguration;
use Kumaro\Shield\Security\Authentication\WordPressTransientLoginAttemptStore;
use Kumaro\Shield\Security\Event\Persistence\WordPressDatabaseConnection;
use Kumaro\Shield\Security\Event\SecurityEventDispatcher;
use Kumaro\Shield\Security\Firewall\RequestMethod;
use Kumaro\Shield\Security\Firewall\RoleClass;
use Kumaro\Shield\Security\Firewall\RouteClass;
use Kumaro\Shield\Security\Firewall\WordpressContext;
use Kumaro\Shield\Security\WafRuntime\WafWordPressIntegration;

/**
 * Single WordPress integration point for monitor-mode abuse
 * intelligence (M7.8).
 *
 * Exactly one production request hook: shutdown. That choice is
 * the outcome-timing answer, and every earlier alternative was
 * rejected for a stated reason:
 * - any pre-routing hook (including the early hook M6 uses)
 *   cannot know the final HTTP outcome: reading the default
 *   status there and calling it a result would fabricate
 *   evidence. M7.5 outcome classes must describe what actually
 *   happened.
 * - shutdown runs after WordPress resolved routing AND after
 *   the response status became real (status_header() has run,
 *   so http_response_code() reports fact, not default), while
 *   the response itself is already committed — so monitor code
 *   running here cannot mutate status, headers, or body even
 *   by accident.
 *
 * One request, one M7 run: a static guard makes repeat shutdown
 * firings (and any re-entry through event persistence) no-ops.
 *
 * Module-boundary discipline:
 * - identity reuses M3 ClientAddress exactly (safest
 *   configuration, trust-none: forwarding headers ignored, so
 *   spoofed XFF can never elect an actor). No second proxy,
 *   XFF, or CIDR logic exists here.
 * - route/auth vocabulary reuses M6 RouteClass, RequestMethod,
 *   RoleClass, and WordpressContext. Only server-known scalars
 *   are read (method, URI shape, script name, server address);
 *   php stream is never reopened, POST/JSON/cookies/query
 *   values are never read, WAF rules never rerun.
 * - M6 evidence reuses the in-request WAF seam
 *   (WafWordPressIntegration::last_observation_summary()):
 *   presence only, severities unknown — so weak or absent WAF
 *   evidence can never corroborate (the safe direction).
 * - M3 evidence reads existing login-attempt state read-only
 *   (no new login hook, no writes); absence or failure reads
 *   as absent, never as suspicion.
 *
 * Safety properties mirror M6: literal-true disable constant
 * short-circuits before any work; CLI never evaluates; every
 * failure fails open with a bounded log line; the callback
 * never mutates the request, globals, or the response.
 */
final class AbuseWordPressIntegration
{
    /**
     * Production hook. Single and late by design (see above).
     */
    public const HOOK = 'shutdown';

    /**
     * Narrow emergency disable: literal boolean true only.
     */
    public const DISABLE_CONSTANT = 'KUMARO_SHIELD_DISABLE_ABUSE_INTELLIGENCE';

    /**
     * M3 read-window default. Matches the M3 default evaluation
     * window exactly; when the administrator configured a custom
     * M3 window, the configured value is consumed instead (see
     * m3_read_window()). A custom-configured M3 window only ever
     * narrows or widens this read-only horizon — failures still
     * need company before they corroborate anything.
     */
    public const M3_READ_WINDOW_SECONDS = 900;

    /**
     * @var bool Static one-run guard (per request).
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
     * @var mixed Stored database handle candidate captured at registration.
     */
    private static $database_handle;

    /**
     * @var int Evaluations actually performed through this path (tests only).
     */
    private static $evaluations = 0;

    /**
     * @var int Successful register() transitions (0|1 by guard; tests only).
     */
    private static $registration_calls = 0;

    /**
     * @var AbuseRuntimeResult|null Last evaluation result (tests/live proof).
     */
    private static $last_result;

    /**
     * @var bool|null Test-only disable override; null means consult the constant.
     */
    private static $test_disable_override;

    /**
     * @var bool|null Test-only CLI override; null means detect the SAPI.
     */
    private static $test_cli_override;

    /**
     * @var \Kumaro\Shield\Security\Abuse\AbuseStateStore|null Test-only store override.
     */
    private static $test_store_override;

    /**
     * @var int|null Test-only clock override (UTC seconds).
     */
    private static $test_now_override;

    /**
     * @var string|null Test-only route override (closed family).
     */
    private static $test_route_override;

    /**
     * @var array{authenticated:bool,role:string}|null Test-only auth override.
     */
    private static $test_auth_override;

    /**
     * @var bool|null Test-only cron override.
     */
    private static $test_cron_override;

    /**
     * @var string|null Test-only outcome override (closed class).
     */
    private static $test_outcome_override;

    /**
     * @var mixed Test-only resolved-address override (null = auto).
     */
    private static $test_resolved_override;

    /**
     * @var bool True once a test resolved-address override is armed.
     */
    private static $test_resolved_armed = false;

    /**
     * @var array<string,mixed>|null Test-only M6 summary override (null = auto seam).
     */
    private static $test_m6_override;

    /**
     * @var bool True once a test M6 override is armed (arrays only; null clears).
     */
    private static $test_m6_armed = false;

    /**
     * @var array<string,mixed>|null Test-only M3 summary override (null = auto read).
     */
    private static $test_m3_override;

    /**
     * @var bool True once a test M3 override is armed.
     */
    private static $test_m3_armed = false;

    /**
     * @var int|null Test-only M3 window override (seconds, clamped to the M3 bounds).
     */
    private static $test_m3_window_override;

    /**
     * @var ActorKeySecretProvider|null Test-only secret provider override.
     */
    private static $test_secret_override;

    /**
     * @var string|null Test-only site-scope override.
     */
    private static $test_scope_override;

    /**
     * @var bool True once a test scope override is armed.
     */
    private static $test_scope_armed = false;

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
     * @param mixed $database Stored WordPress database handle (or null).
     */
    public static function register(?SecurityEventDispatcher $dispatcher = null, $database = null): void
    {
        if (self::$registered) {
            return;
        }

        self::$registered = true;
        self::$dispatcher = $dispatcher;
        self::$database_handle = $database;
        self::$registration_calls = 1;

        if (!function_exists('add_action')) {
            return;
        }

        add_action(self::HOOK, [self::class, 'handle_shutdown']);
    }

    /**
     * WordPress shutdown callback. Reads late lifecycle facts,
     * runs the bounded monitor composition once, never writes
     * the request or the response. Never throws past WordPress.
     */
    public static function handle_shutdown(): void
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
            $now = self::now();

            $resolved = self::resolve_client_address();
            $identity = ActorIdentity::from_resolved_client_address($resolved);

            $actor = self::derive_actor($identity);

            $route         = self::resolve_route_family($resolved);
            $method        = self::resolve_method();
            $auth_context  = self::resolve_auth_context();
            $cron          = self::is_cron_context();
            $trust         = $cron
                ? ExpectedAutomation::create(ExpectedAutomation::CRON_LOOPBACK, 'local-config:cron')
                : ExpectedAutomation::none();
            $m6_summary    = self::resolve_m6_summary();
            $m3_summary    = self::resolve_m3_summary($resolved, $identity, $now);
            $outcome_class = self::resolve_outcome();

            $store = self::compose_store();

            if ($store === null) {
                return;
            }

            $runtime = new AbuseRuntime($store, $dispatcher);

            self::$last_result = $runtime->handle_request(
                $actor,
                $route,
                $method,
                $auth_context['authenticated'],
                $auth_context['privileged'],
                $outcome_class,
                $m6_summary,
                $m3_summary,
                $trust,
                $now
            );

            self::$evaluations++;
        } catch (\Throwable $failure) {
            unset($failure);

            error_log('Kumaro Shield: abuse monitor evaluation failed; request unaffected.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; exception unset, request unaffected); abuse-monitor failures must stay visible, never silent.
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

        return defined(self::DISABLE_CONSTANT) && constant(self::DISABLE_CONSTANT) === true;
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

    public static function last_result(): ?AbuseRuntimeResult
    {
        return self::$last_result;
    }

    /**
     * @param mixed $store
     */
    public static function set_test_store_override($store): void
    {
        self::$test_store_override = $store instanceof \Kumaro\Shield\Security\Abuse\AbuseStateStore
            ? $store
            : null;
    }

    public static function set_test_now_override(?int $now): void
    {
        self::$test_now_override = $now;
    }

    /**
     * @param mixed $route
     */
    public static function set_test_route_override($route): void
    {
        self::$test_route_override = is_string($route) && RouteClass::is_valid($route) ? $route : null;
    }

    /**
     * @param mixed $auth
     */
    public static function set_test_auth_override($auth): void
    {
        if (!is_array($auth)
            || !array_key_exists('authenticated', $auth)
            || !array_key_exists('role', $auth)) {
            self::$test_auth_override = null;

            return;
        }

        $role = is_string($auth['role']) && RoleClass::is_valid($auth['role'])
            ? $auth['role']
            : RoleClass::OTHER_AUTHENTICATED;

        self::$test_auth_override = [
            'authenticated' => (bool) $auth['authenticated'],
            'role'          => $role,
        ];
    }

    public static function set_test_cron_override(?bool $cron): void
    {
        self::$test_cron_override = $cron;
    }

    /**
     * @param mixed $outcome
     */
    public static function set_test_outcome_override($outcome): void
    {
        self::$test_outcome_override = is_string($outcome) && OutcomeClass::is_valid($outcome)
            ? $outcome
            : null;
    }

    /**
     * @param mixed $resolved
     */
    public static function set_test_resolved_override($resolved): void
    {
        self::$test_resolved_override = $resolved;
        self::$test_resolved_armed    = true;
    }

    /**
     * @param mixed $summary
     */
    public static function set_test_m6_override($summary): void
    {
        if ($summary === null) {
            self::$test_m6_override = null;
            self::$test_m6_armed    = false;

            return;
        }

        self::$test_m6_override = is_array($summary) ? self::string_keyed($summary) : null;
        self::$test_m6_armed    = true;
    }

    /**
     * @param mixed $summary
     */
    public static function set_test_m3_override($summary): void
    {
        if ($summary === null) {
            self::$test_m3_override = null;
            self::$test_m3_armed    = false;

            return;
        }

        self::$test_m3_override = is_array($summary) ? self::string_keyed($summary) : null;
        self::$test_m3_armed    = true;
    }

    /**
     * @param mixed $window
     */
    public static function set_test_m3_window_override($window): void
    {
        if (!is_int($window)
            || $window < AuthenticationProtectionConfiguration::MIN_OBSERVATION_WINDOW_SECONDS
            || $window > AuthenticationProtectionConfiguration::MAX_OBSERVATION_WINDOW_SECONDS) {
            self::$test_m3_window_override = null;

            return;
        }

        self::$test_m3_window_override = $window;
    }

    /**
     * @param mixed $provider
     */
    public static function set_test_secret_override($provider): void
    {
        self::$test_secret_override = $provider instanceof ActorKeySecretProvider ? $provider : null;
    }

    /**
     * @param mixed $scope
     */
    public static function set_test_scope_override($scope): void
    {
        if ($scope === null) {
            self::$test_scope_override = null;
            self::$test_scope_armed    = false;

            return;
        }

        self::$test_scope_override = is_string($scope) ? $scope : null;
        self::$test_scope_armed    = true;
    }

    /**
     * Keep only string keys from untrusted test input so the
     * override always matches the declared property shape.
     *
     * @param array<mixed,mixed> $input
     * @return array<string,mixed>
     */
    private static function string_keyed(array $input): array
    {
        $clean = [];

        foreach ($input as $key => $value) {
            if (is_string($key)) {
                $clean[$key] = $value;
            }
        }

        return $clean;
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
        self::$database_handle                  = null;
        self::$evaluations           = 0;
        self::$registration_calls    = 0;
        self::$last_result           = null;
        self::$test_disable_override = null;
        self::$test_cli_override     = null;
        self::$test_store_override   = null;
        self::$test_now_override     = null;
        self::$test_route_override   = null;
        self::$test_auth_override    = null;
        self::$test_cron_override    = null;
        self::$test_outcome_override = null;
        self::$test_resolved_override = null;
        self::$test_resolved_armed   = false;
        self::$test_m6_override      = null;
        self::$test_m6_armed         = false;
        self::$test_m3_override      = null;
        self::$test_m3_armed         = false;
        self::$test_m3_window_override = null;
        self::$test_secret_override  = null;
        self::$test_scope_override   = null;
        self::$test_scope_armed      = false;
    }

    private static function now(): int
    {
        if (self::$test_now_override !== null) {
            return self::$test_now_override;
        }

        return time();
    }

    /**
     * M3 identity reuse, exactly: the same resolver class with
     * its safest configuration (no forwarded-header trust), the
     * same canonicalization the M3 module relies on. Spoofed
     * forwarding data is ignored by construction; ambiguity
     * yields the unknown sentinel, which never receives
     * persistent state.
     *
     * @return mixed Canonical IP, the unknown sentinel, or test input.
     */
    private static function resolve_client_address()
    {
        if (self::$test_resolved_armed) {
            return self::$test_resolved_override;
        }

        try {
            return (new ClientAddress())->resolve();
        } catch (\Throwable $failure) {
            unset($failure);

            return 'unknown';
        }
    }

    /**
     * Derive the bounded actor key, or null for the unknown path.
     * No suitable secret material fails open to unknown identity:
     * no fallback secret is ever invented (a fallback would merge
     * unrelated actors across installs — the exact harm the
     * rotation contract forbids).
     */
    private static function derive_actor(ActorIdentity $identity): ?\Kumaro\Shield\Security\Abuse\ActorKey
    {
        if (!$identity->is_known()) {
            return null;
        }

        try {
            $secret_provider = self::$test_secret_override !== null
                ? self::$test_secret_override
                : new WordPressActorKeySecretProvider();

            if (!$secret_provider->has_secret()) {
                return null;
            }

            $scope = self::$test_scope_armed && self::$test_scope_override !== null
                ? self::$test_scope_override
                : (new WordPressActorSiteScopeProvider())->site_scope();

            if (!WordPressActorSiteScopeProvider::is_valid_scope($scope)) {
                return null;
            }

            $key_factory = new ActorKeyFactory($secret_provider, self::scope_provider_for($scope));

            return $key_factory->derive($identity);
        } catch (\Throwable $failure) {
            unset($failure);

            return null;
        }
    }

    /**
     * Adapt a resolved scope string to the provider contract
     * without reimplementing scope derivation.
     */
    private static function scope_provider_for(string $scope): \Kumaro\Shield\Security\Abuse\ActorSiteScopeProvider
    {
        return new class($scope) implements \Kumaro\Shield\Security\Abuse\ActorSiteScopeProvider {
            /**
             * @var string
             */
            private $scope;

            public function __construct(string $scope)
            {
                $this->scope = $scope;
            }

            public function site_scope(): string
            {
                return $this->scope;
            }
        };
    }

    /**
     * Bounded route resolution from late lifecycle facts. Order
     * is deliberate: WordPress-resolved signals first (most
     * authoritative), then server-known script names (exact M6
     * rules), then loopback shape (exact M6 rule), then URI
     * shape prefixes (M6 rules), then the neutral default.
     * Never returns webhook: that class requires explicit
     * trusted-registration metadata, never inference. Only
     * server scalars are read; values never are.
     *
     * @param mixed $resolved M3-resolved client address (loopback check only).
     */
    private static function resolve_route_family($resolved): string
    {
        if (self::$test_route_override !== null) {
            return self::$test_route_override;
        }

        try {
            if (function_exists('wp_doing_ajax') && (bool) wp_doing_ajax()) {
                return RouteClass::AJAX;
            }

            if (defined('REST_REQUEST') && (bool) constant('REST_REQUEST')) {
                return RouteClass::REST;
            }

            if (self::is_cron_context()) {
                return RouteClass::CRON;
            }

            $script = '';

            if (isset($_SERVER['SCRIPT_NAME']) && is_string($_SERVER['SCRIPT_NAME'])) {
                $raw_script = function_exists('wp_unslash') ? wp_unslash($_SERVER['SCRIPT_NAME']) : $_SERVER['SCRIPT_NAME']; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- wp_unslash() IS applied whenever WordPress is loaded (always in production); the flags mark the WP-free fallback branch this pure file requires for unit tests. The value feeds a basename literal comparison only, never output, storage, or SQL.
                $script     = strtolower(basename($raw_script));
            }

            if ($script === 'xmlrpc.php') {
                return RouteClass::XMLRPC;
            }

            if ($script === 'wp-login.php') {
                return RouteClass::LOGIN;
            }

            if ($script === 'admin-ajax.php') {
                return RouteClass::AJAX;
            }

            if ($script === 'wp-cron.php') {
                return RouteClass::CRON;
            }

            if (function_exists('is_admin') && (bool) is_admin()) {
                return RouteClass::WP_ADMIN;
            }

            $remote = is_string($resolved) ? $resolved : 'unknown';
            $server = isset($_SERVER['SERVER_ADDR']) && is_string($_SERVER['SERVER_ADDR'])
                ? (function_exists('wp_unslash') ? wp_unslash($_SERVER['SERVER_ADDR']) : $_SERVER['SERVER_ADDR']) // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- wp_unslash() IS applied whenever WordPress is loaded (always in production); the flags mark the WP-free fallback branch this pure file requires for unit tests. The value feeds a loopback equality check only, never output, storage, or SQL.
                : '';

            if (self::is_loopback_shape($remote, $server)) {
                return RouteClass::LOOPBACK;
            }

            $path = '/';

            if (isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI'])) {
                $raw_uri = function_exists('wp_unslash') ? wp_unslash($_SERVER['REQUEST_URI']) : $_SERVER['REQUEST_URI']; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- wp_unslash() IS applied whenever WordPress is loaded (always in production); the flags mark the WP-free fallback branch this pure file requires for unit tests. The value feeds a literal URI-prefix match only, never output, storage, or SQL.
                $parsed  = function_exists('wp_parse_url') ? wp_parse_url($raw_uri, PHP_URL_PATH) : parse_url($raw_uri, PHP_URL_PATH); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- FP: WP-free fallback only; wp_parse_url() is preferred whenever WordPress is loaded, and the result feeds a literal prefix match, never a security boundary.

                if (is_string($parsed) && $parsed !== '') {
                    $path = strtolower($parsed);
                }
            }

            if (strpos($path, '/wp-json/') === 0 || $path === '/wp-json') {
                return RouteClass::REST;
            }

            if (strpos($path, '/wp-admin/') === 0 || $path === '/wp-admin') {
                return RouteClass::WP_ADMIN;
            }

            if (strpos($path, '/wp-login.php') === 0) {
                return RouteClass::LOGIN;
            }

            if (strpos($path, '/xmlrpc.php') === 0) {
                return RouteClass::XMLRPC;
            }

            if ($path === '/') {
                return RouteClass::FRONTEND;
            }

            return RouteClass::OTHER;
        } catch (\Throwable $failure) {
            unset($failure);

            return RouteClass::OTHER;
        }
    }

    /**
     * Exact M6 loopback shape rule: loopback is request context,
     * never authorization. No trust follows from it.
     */
    private static function is_loopback_shape(string $remote, string $server_addr): bool
    {
        if ($remote === 'unknown' || $remote === '') {
            return false;
        }

        if ($remote === '127.0.0.1' || $remote === '::1') {
            return true;
        }

        if (strpos($remote, '127.') === 0 && filter_var($remote, FILTER_VALIDATE_IP) !== false) {
            return true;
        }

        if ($server_addr !== '') {
            return $remote === $server_addr;
        }

        return false;
    }

    /**
     * Closed method token from the server-known method scalar.
     * Values, bodies, and headers are never consulted.
     */
    private static function resolve_method(): string
    {
        try {
            $raw = isset($_SERVER['REQUEST_METHOD']) ? (function_exists('wp_unslash') ? wp_unslash($_SERVER['REQUEST_METHOD']) : $_SERVER['REQUEST_METHOD']) : null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- wp_unslash() IS applied whenever WordPress is loaded (always in production); the flags mark the WP-free fallback branch this pure file requires for unit tests. The value feeds the closed RequestMethod token classifier only, never output, storage, or SQL.

            return RequestMethod::from_raw($raw)->value();
        } catch (\Throwable $failure) {
            unset($failure);

            return RequestMethod::from_raw(null)->value();
        }
    }

    /**
     * Coarse authentication context only: logged-in flag, role
     * band, privilege flag. No names, emails, capabilities, or
     * tokens. Privileged means administrator-band only — the
     * narrowest defensible mapping, informational, never a
     * bypass.
     *
     * @return array{authenticated:bool,role:string,privileged:bool}
     */
    private static function resolve_auth_context(): array
    {
        if (self::$test_auth_override !== null) {
            $override = self::$test_auth_override;

            return [
                'authenticated' => $override['authenticated'],
                'role'          => $override['authenticated'] ? $override['role'] : RoleClass::ANONYMOUS,
                'privileged'    => $override['authenticated'] && $override['role'] === RoleClass::ADMINISTRATOR,
            ];
        }

        try {
            $authenticated = function_exists('is_user_logged_in')
                ? (bool) is_user_logged_in()
                : false;

            $roles = [];

            if ($authenticated && function_exists('wp_get_current_user')) {
                // M6 precedent: core guarantees the user object and
                // its role list; unexpected shapes fall through to
                // the outer guard plus the coercing factories below.
                $roles = array_values(wp_get_current_user()->roles);
            }

            $band = RoleClass::from_wordpress_roles($roles, $authenticated);

            $wordpress = WordpressContext::from_scalars($authenticated, $band, 0);

            return [
                'authenticated' => $wordpress->is_authenticated(),
                'role'          => $wordpress->role_class(),
                'privileged'    => $wordpress->is_authenticated()
                    && $wordpress->role_class() === RoleClass::ADMINISTRATOR,
            ];
        } catch (\Throwable $failure) {
            unset($failure);

            return [
                'authenticated' => false,
                'role'          => RoleClass::ANONYMOUS,
                'privileged'    => false,
            ];
        }
    }

    /**
     * Server-side cron context only (DOING_CRON via core
     * accessor). No request field can assert this.
     */
    private static function is_cron_context(): bool
    {
        if (self::$test_cron_override !== null) {
            return self::$test_cron_override;
        }

        try {
            return function_exists('wp_doing_cron') && (bool) wp_doing_cron();
        } catch (\Throwable $failure) {
            unset($failure);

            return false;
        }
    }

    /**
     * In-request M6 artifact reuse through the narrow seam:
     * presence only. Severities stay unknown by design, so a
     * weak or absent WAF signal can never corroborate. M6
     * failure or absence therefore degrades M7 toward quiet —
     * never toward stronger concern.
     *
     * @return array{observation_present:bool,highest_severity:string|null,highest_confidence:string|null,categories:array<int,string>}|null
     */
    private static function resolve_m6_summary(): ?array
    {
        if (self::$test_m6_armed) {
            $summary = self::$test_m6_override;

            if (!is_array($summary)) {
                return null;
            }

            return [
                'observation_present' => isset($summary['observation_present'])
                    ? (bool) $summary['observation_present']
                    : false,
                'highest_severity'    => null,
                'highest_confidence'  => null,
                'categories'          => [],
            ];
        }

        try {
            $seam = WafWordPressIntegration::last_observation_summary();

            if (!is_array($seam)) {
                return null;
            }

            return [
                'observation_present' => (bool) $seam['observation_present'],
                'highest_severity'    => null,
                'highest_confidence'  => null,
                'categories'          => [],
            ];
        } catch (\Throwable $failure) {
            unset($failure);

            return null;
        }
    }

    /**
     * M3 evidence reuse: read-only count of recorded failures
     * for this network identity inside the M3 read window, from
     * the existing transient tracker. No new hook, no writes,
     * no usernames. Unknown identities are never read (no
     * shared unknown bucket exists). Missing API, empty state,
     * or any failure reads as absent — never as suspicion.
     *
     * @param mixed $resolved M3-resolved client address.
     * @return array{auth_failure_observed:bool}|null
     */
    private static function resolve_m3_summary($resolved, ActorIdentity $identity, int $now): ?array
    {
        if (self::$test_m3_armed) {
            $summary = self::$test_m3_override;

            if (!is_array($summary)) {
                return null;
            }

            return ['auth_failure_observed' => !empty($summary['auth_failure_observed'])];
        }

        if (!$identity->is_known() || !is_string($resolved) || $resolved === '') {
            return null;
        }

        if (!function_exists('get_transient')) {
            return null;
        }

        try {
            $window = self::m3_read_window();
            $cutoff = $now - $window;

            if ($cutoff < 0) {
                $cutoff = 0;
            }

            $evaluator = new LoginAbuseEvaluator(
                new WordPressTransientLoginAttemptStore($window),
                $window,
                2
            );

            $count = $evaluator->failure_count_since(
                $resolved,
                new \DateTimeImmutable('@' . $cutoff)
            );

            return ['auth_failure_observed' => $count > 0];
        } catch (\Throwable $failure) {
            unset($failure);

            return null;
        }
    }

    /**
     * M3 read horizon: the administrator-configured M3
     * observation window when safely readable, else the M3
     * default. Reuses the existing M3 configuration loader
     * read-only (no duplication, no writes, safe defaults on
     * any trouble) so M7 always reasons over the same horizon
     * the M3 module uses. Costs one option read, which
     * WordPress serves from its object cache on warm
     * requests.
     */
    private static function m3_read_window(): int
    {
        if (self::$test_m3_window_override !== null) {
            return self::$test_m3_window_override;
        }

        try {
            $window = (new WordPressAuthenticationProtectionConfiguration())->load()->observation_window_seconds();

            if ($window >= AuthenticationProtectionConfiguration::MIN_OBSERVATION_WINDOW_SECONDS
                && $window <= AuthenticationProtectionConfiguration::MAX_OBSERVATION_WINDOW_SECONDS) {
                return $window;
            }
        } catch (\Throwable $failure) {
            unset($failure);
        }

        return self::M3_READ_WINDOW_SECONDS;
    }

    /**
     * Late outcome normalization. Routing fact (is_404) wins
     * over the numeric status for the missing-resource class;
     * otherwise the shutdown-time status is normalized; anything
     * unreadable becomes UNKNOWN (counts as neither missing nor
     * error — the safe degraded shape).
     */
    private static function resolve_outcome(): string
    {
        if (self::$test_outcome_override !== null) {
            return self::$test_outcome_override;
        }

        $is_404  = false;
        $status  = null;

        try {
            if (function_exists('is_404')) {
                $is_404 = (bool) is_404();
            }
        } catch (\Throwable $failure) {
            unset($failure);
        }

        try {
            if (function_exists('http_response_code')) {
                $code = http_response_code();

                if (is_int($code)) {
                    $status = $code;
                }
            }
        } catch (\Throwable $failure) {
            unset($failure);
        }

        return self::normalize_outcome($status, $is_404);
    }

    /**
     * Pure outcome mapping for tests and the live handler.
     *
     * @param mixed $status Untrusted HTTP status candidate.
     */
    public static function normalize_outcome($status, bool $is_404 = false): string
    {
        if ($is_404) {
            return OutcomeClass::MISSING;
        }

        return OutcomeClass::from_status($status);
    }

    /**
     * Compose the production behavioral store, or null when no
     * store can be composed (fail-open: the request runs without
     * M7 intelligence). A composed store whose table is absent
     * still degrades per-operation inside the intelligences —
     * schema absence never breaks the request.
     *
     * @return \Kumaro\Shield\Security\Abuse\AbuseStateStore|null
     */
    private static function compose_store()
    {
        if (self::$test_store_override instanceof \Kumaro\Shield\Security\Abuse\AbuseStateStore) {
            return self::$test_store_override;
        }

        try {
            $candidate_db = self::$database_handle;

            if (!is_object($candidate_db) || !($candidate_db instanceof \wpdb)) {
                return null;
            }

            if ($candidate_db->prefix === '') {
                return null;
            }

            $scope = self::$test_scope_armed && self::$test_scope_override !== null
                ? self::$test_scope_override
                : (new WordPressActorSiteScopeProvider())->site_scope();

            if (!WordPressActorSiteScopeProvider::is_valid_scope($scope)) {
                return null;
            }

            return new WordPressAbuseStateStore(
                new WordPressDatabaseConnection($candidate_db),
                AbuseStateSchema::table_name($candidate_db->prefix),
                $scope
            );
        } catch (\Throwable $failure) {
            unset($failure);

            return null;
        }
    }
}
