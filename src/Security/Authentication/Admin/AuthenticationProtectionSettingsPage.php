<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication\Admin;

use Kumaro\Shield\Authorization\Authorization;
use Kumaro\Shield\Authorization\Capability;
use Kumaro\Shield\Authorization\WordPressAuthorization;
use Kumaro\Shield\Configuration\WordPressConfiguration;
use Kumaro\Shield\Security\Authentication\AuthenticationDiagnostic;
use Kumaro\Shield\Security\Authentication\AuthenticationDiagnostics;
use Kumaro\Shield\Security\Authentication\AuthenticationEventPresenter;
use Kumaro\Shield\Security\Authentication\AuthenticationProtectionConfiguration;
use Kumaro\Shield\Security\Authentication\RecentAuthenticationActivity;
use Kumaro\Shield\Security\Authentication\TrustedProxyConfiguration;
use Kumaro\Shield\Security\Activity\SecurityActivityPresenter;
use Kumaro\Shield\Security\Activity\SecurityActivityQuery;
use Kumaro\Shield\Security\Activity\SecurityActivityRenderer;
use Kumaro\Shield\Security\Event\Persistence\SecurityEventRepository;
use Kumaro\Shield\Security\Findings\Finding;
use Kumaro\Shield\Security\Scanner\Admin\ScanAdminController;
use Kumaro\Shield\Security\Scanner\Admin\ScanAdminRenderer;
use Kumaro\Shield\Security\Scanner\Admin\ScanAdminViewService;
use Kumaro\Shield\Security\Hardening\Admin\HardeningAdminActionHandler;
use Kumaro\Shield\Security\Hardening\Admin\HardeningAdminRenderer;
use Kumaro\Shield\Security\Hardening\Admin\HardeningAdminViewService;
use Kumaro\Shield\Security\Hardening\Admin\HardeningPilotAction;
use Kumaro\Shield\Security\Hardening\Admin\HardeningPilotActionRenderer;
use Kumaro\Shield\Security\Hardening\Admin\ApplicationPasswordAction;
use Kumaro\Shield\Security\Hardening\Admin\ApplicationPasswordActionRenderer;
use Kumaro\Shield\Security\Hardening\Admin\ApplicationPasswordBlocked;
use Kumaro\Shield\Security\Hardening\Admin\LoginErrorDisclosureAction;
use Kumaro\Shield\Security\Hardening\Admin\LoginErrorDisclosureActionRenderer;
use Kumaro\Shield\Security\Hardening\Admin\LoginErrorDisclosureBlocked;
use Kumaro\Shield\Security\Hardening\Admin\HardeningPilotConflict;
use Kumaro\Shield\Security\Hardening\Admin\HardeningStatusRenderer;
use Kumaro\Shield\Security\Hardening\Execution\ApplicationPasswordRemediationGate;
use Kumaro\Shield\Security\Hardening\Execution\HardeningAutomaticExecutionPolicy;
use Kumaro\Shield\Security\Hardening\Execution\HardeningExecutionController;
use Kumaro\Shield\Security\Hardening\HardeningAssessment;
use Kumaro\Shield\Security\Hardening\HardeningCatalog;
use Kumaro\Shield\Security\Hardening\Remediation\Admin\HardeningRemediationPlanRenderer;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationCatalog;
use Kumaro\Shield\Support\RequestSanitization;

/**
 * Small M3.3 administration surface, M3.4 operational visibility,
 * M4.1 read-only hardening status, M4.2 read-only remediation
 * planning: Settings → Kumaro Shield.
 *
 * Bounded by design: authentication-protection controls only (enable,
 * threshold, window, three lockout tiers, quiet period, trusted
 * proxies) plus a read-only status view (protection status,
 * effective policy, proxy status, recent activity, diagnostics,
 * hardening status, remediation planning, recovery). No charts, no security center, no reporting, no REST —
 * one options-page form with capability + nonce gating, atomic
 * whole-configuration validation (never half-valid persistence),
 * and fully escaped output (no stored/reflected XSS, raw forwarded
 * headers never appear here).
 *
 * Read-oriented: the overview consumes the effective validated
 * configuration, typed diagnostics, and a bounded repository query;
 * it calculates no policy, duplicates no enforcement logic, and
 * never emits security events. Enforcement works identically when
 * this page is never loaded.
 *
 * All WordPress I/O is injected (authorization, option reader/
 * writer, nonce verifier, event repository, time formatter) so unit
 * tests run without WordPress. Site-scoped: the single
 * kumaro_shield_settings option and the current site's events,
 * never Network Admin, never network-wide.
 */
final class AuthenticationProtectionSettingsPage
{
    /**
     * Options-page menu slug.
     */
    public const MENU_SLUG = 'kumaro-shield';

    /**
     * Nonce action + field for settings writes.
     */
    public const NONCE_ACTION = 'kumaro_shield_save_protection';
    public const NONCE_FIELD  = 'kumaro_shield_protection_nonce';

    /**
     * @var Authorization
     */
    private $authorization;

    /**
     * @var callable Option reader: receives the option name.
     */
    private $option_reader;

    /**
     * @var callable Option writer: receives the option name and value.
     */
    private $option_writer;

    /**
     * @var callable Nonce verifier: receives (nonce, action).
     */
    private $nonce_verifier;

    /**
     * @var SecurityEventRepository|null Durable event history for the
     *     read-only activity view; null outside a full runtime.
     */
    private $repository;

    /**
     * @var callable Formats occurrence instants: (\DateTimeImmutable): string.
     */
    private $time_formatter;

    /**
     * @var HardeningAdminViewService|null Hardening operations composition;
     *     null preserves the pre-M4.8 page without the operations view.
     */
    private $hardening_view;

    /**
     * @var HardeningAdminActionHandler|null Hardening governance POST
     *     handling; null preserves the pre-M4.8 page behavior.
     */
    private $hardening_actions;

    /**
     * @var callable Creates nonces for hardening forms: (string $action): string.
     */
    private $hardening_nonce_factory;

    /**
     * @var callable|null Provides the single pilot display
     *     model: (): ?HardeningPilotAction (explicit action) or
     *     (): ?HardeningPilotConflict (stored-policy conflict).
     *     Null preserves the page without the pilot section.
     */
    private $hardening_pilot_provider;

    /**
     * @var callable|null Provides the Application Password
     *     display model: (): ?ApplicationPasswordAction
     *     (credential-aware action), (): ?HardeningPilotConflict
     *     (stored-policy conflict), or
     *     (): ?ApplicationPasswordBlocked (blocked state).
     *     Null preserves the page without that section.
     */
    private $hardening_app_passwords_provider;

    /**
     * @var callable|null Provides the login error disclosure
     *     display model: (): ?LoginErrorDisclosureAction
     *     (explicit action), (): ?HardeningPilotConflict
     *     (stored-policy conflict), or
     *     (): ?LoginErrorDisclosureBlocked (blocked state).
     *     Null preserves the page without that section.
     */
    private $hardening_login_errors_provider;

    /**
     * @var ScanAdminController|null Scan POST handling (start,
     *     resume, cancel, finding acknowledgement); null
     *     preserves the pre-WP1-A page without scan actions.
     */
    private $scan_actions;

    /**
     * @var ScanAdminViewService|null Scan status + findings read
     *     model; null preserves the pre-WP1-A page without the
     *     scan section.
     */
    private $scan_view;

    /**
     * @var callable Creates nonces for scan forms: (string $action): string.
     */
    private $scan_nonce_factory;

    /**
     * @param callable|null $option_reader (string $name): mixed.
     * @param callable|null $option_writer (string $name, array $value): bool.
     * @param callable|null $nonce_verifier (string $nonce, string $action): bool.
     * @param callable|null $time_formatter (\DateTimeImmutable $at): string.
     * @param callable|null $hardening_nonce_factory Receives the nonce action; returns the nonce value.
     * @param callable|null $hardening_pilot_provider Receives nothing; returns the pilot action,
     *     the pilot conflict notice, or null.
     * @param callable|null $hardening_app_passwords_provider Receives nothing; returns the
     *     Application Password action, conflict notice, blocked notice, or null.
     * @param callable|null $hardening_login_errors_provider Receives nothing; returns the
     *     login error disclosure action, conflict notice, blocked notice, or null.
     */
    public function __construct(
        ?Authorization $authorization = null,
        ?callable $option_reader = null,
        ?callable $option_writer = null,
        ?callable $nonce_verifier = null,
        ?SecurityEventRepository $repository = null,
        ?callable $time_formatter = null,
        ?HardeningAdminViewService $hardening_view = null,
        ?HardeningAdminActionHandler $hardening_actions = null,
        ?callable $hardening_nonce_factory = null,
        ?callable $hardening_pilot_provider = null,
        ?callable $hardening_app_passwords_provider = null,
        ?callable $hardening_login_errors_provider = null,
        ?ScanAdminController $scan_actions = null,
        ?ScanAdminViewService $scan_view = null,
        ?callable $scan_nonce_factory = null
    ) {
        $this->authorization = $authorization ?? new WordPressAuthorization();

        $this->option_reader = $option_reader ?? static function (string $name) {
            return function_exists('get_option') ? get_option($name, []) : [];
        };

        $this->option_writer = $option_writer ?? static function (string $name, array $value): bool {
            if (!function_exists('update_option')) {
                return false;
            }

            return update_option($name, $value) !== false;
        };

        $this->nonce_verifier = $nonce_verifier ?? static function (string $nonce, string $action): bool {
            if (!function_exists('wp_verify_nonce')) {
                return false;
            }

            return wp_verify_nonce($nonce, $action) !== false;
        };

        $this->repository = $repository;

        $this->hardening_view    = $hardening_view;
        $this->hardening_actions = $hardening_actions;

        $this->hardening_pilot_provider = $hardening_pilot_provider;
        $this->hardening_app_passwords_provider = $hardening_app_passwords_provider;
        $this->hardening_login_errors_provider = $hardening_login_errors_provider;

        $this->hardening_nonce_factory = $hardening_nonce_factory ?? static function (string $action): string {
            if (!function_exists('wp_create_nonce') || $action === '') {
                return '';
            }

            return wp_create_nonce($action);
        };

        $this->scan_actions = $scan_actions;
        $this->scan_view    = $scan_view;

        $this->scan_nonce_factory = $scan_nonce_factory ?? static function (string $action): string {
            if (!function_exists('wp_create_nonce') || $action === '') {
                return '';
            }

            return wp_create_nonce($action);
        };

        $this->time_formatter = $time_formatter ?? static function (\DateTimeImmutable $at): string {
            if (function_exists('wp_date')) {
                $formatted = wp_date('Y-m-d H:i:s T', $at->getTimestamp());

                if (is_string($formatted) && $formatted !== '') {
                    return $formatted;
                }
            }

            return $at->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s') . ' UTC';
        };
    }

    public function boot(): void
    {
        if (!function_exists('add_action')) {
            return;
        }

        add_action('admin_menu', [$this, 'register_menu']);
    }

    /**
     * Register Settings → Kumaro Shield (called on admin_menu).
     */
    public function register_menu(): void
    {
        if (!function_exists('add_options_page')) {
            return;
        }

        add_options_page(
            'Kumaro Shield',
            'Kumaro Shield',
            Capability::MANAGE,
            self::MENU_SLUG,
            [$this, 'render']
        );
    }

    public function current_configuration(): AuthenticationProtectionConfiguration
    {
        try {
            $stored = call_user_func($this->option_reader, WordPressConfiguration::OPTION_NAME);
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: protection settings unreadable; using safe defaults.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.

            return AuthenticationProtectionConfiguration::defaults();
        }

        return AuthenticationProtectionConfiguration::from_array($stored);
    }

    /**
     * Validate + persist one settings submission atomically.
     *
     * Order: authorization → nonce → normalize → validate whole
     * configuration → single option update. Any failure persists
     * nothing and reports errors; persistence failure never claims
     * success.
     *
     * @param array<mixed> $post Allowlist-extracted POST-like payload
     *     (see RequestSanitization::pick()); direct callers must not
     *     pass whole raw snapshots.
     * @return array{saved:bool,errors:array<int,string>,message:string}
     */
    public function handle_save(array $post): array
    {
        if (!$this->authorization->can_manage()) {
            return ['saved' => false, 'errors' => ['You are not allowed to manage these settings.'], 'message' => ''];
        }

        $present_nonce = array_key_exists(self::NONCE_FIELD, $post);
        $raw_nonce     = $present_nonce ? $post[self::NONCE_FIELD] : null;
        $nonce         = is_string($raw_nonce) ? RequestSanitization::text($raw_nonce) : null;

        if ($nonce === null) {
            // Absent/empty stays "missing"; present-but-unsanitizable
            // (overlong, sanitized away, or a null extraction marker)
            // is "invalid". Either way the value never reaches the
            // pluggable verifier.
            $missing = !$present_nonce || $raw_nonce === '';

            return ['saved' => false, 'errors' => [$missing ? 'Settings nonce is missing.' : 'Settings nonce is invalid.'], 'message' => ''];
        }

        try {
            $verified = (bool) call_user_func($this->nonce_verifier, $nonce, self::NONCE_ACTION);
        } catch (\Throwable $e) {
            return ['saved' => false, 'errors' => ['Settings nonce could not be verified.'], 'message' => ''];
        }

        if (!$verified) {
            return ['saved' => false, 'errors' => ['Settings nonce is invalid.'], 'message' => ''];
        }

        $submitted = self::normalize_submission($post);
        $errors    = AuthenticationProtectionConfiguration::validate($submitted);

        if (count($errors) > 0) {
            return ['saved' => false, 'errors' => $errors, 'message' => ''];
        }

        $canonical = AuthenticationProtectionConfiguration::from_array($submitted)->to_array();

        try {
            $written = call_user_func($this->option_writer, WordPressConfiguration::OPTION_NAME, $canonical);
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: protection settings could not be stored.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.

            return ['saved' => false, 'errors' => ['Settings could not be stored.'], 'message' => ''];
        }

        if ($written !== true) {
            // update_option() reports false both when the submitted
            // values are already stored and when the write genuinely
            // failed: re-read and compare instead of guessing, so an
            // identical valid resave is never misreported as a
            // storage failure (INC-01) and a failed write is never
            // reported as successful.
            try {
                $stored = call_user_func($this->option_reader, WordPressConfiguration::OPTION_NAME);
                $stored_canonical = AuthenticationProtectionConfiguration::from_array($stored)->to_array();
            } catch (\Throwable $e) {
                return ['saved' => false, 'errors' => ['Settings could not be stored.'], 'message' => ''];
            }

            if ($stored_canonical === $canonical) {
                return ['saved' => true, 'errors' => [], 'message' => 'Settings are already up to date.'];
            }

            return ['saved' => false, 'errors' => ['Settings could not be stored.'], 'message' => ''];
        }

        return ['saved' => true, 'errors' => [], 'message' => 'Protection settings saved.'];
    }

    /**
     * WordPress render callback: capability-gated, processes a POSTed
     * save or a hardening governance submission when present, then
     * echoes the read-only overview followed by the configuration
     * form — all fully escaped HTML passed through an explicit
     * allowlist. A plain GET never writes anything: only a
     * recognized POST family reaches its handler. Requires the
     * WordPress escaping API (wp_kses) at render time; unit tests
     * provide a passthrough double (see tests/bootstrap.php).
     */
    public function render(): void
    {
        if (!$this->authorization->can_manage()) {
            echo wp_kses(
                '<div class="wrap"><p>' . self::escape('You are not allowed to manage these settings.') . '</p></div>',
                self::kses_allowlist()
            );

            return;
        }

        $errors  = [];
        $message = '';

        /** @var array{code:string,kind:string}|null $hardening_notice */
        $hardening_notice = null;

        /** @var array{code:string,kind:string}|null $scan_notice */
        $scan_notice = null;

        // Type-gated scalar unslashed exactly once (CTO-RC09-03
        // order): presence and string type are established before
        // any unslash; text() then bounds and sanitizes.
        $raw_method = isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD']) ? (function_exists('wp_unslash') ? wp_unslash($_SERVER['REQUEST_METHOD']) : $_SERVER['REQUEST_METHOD']) : null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- WP-slash normalization is applied to the type-gated scalar whenever WordPress is loaded (always in production); the flags mark the WP-free fallback branch kept for unit tests. The value feeds the POST-gate string comparison only, never output, storage, or SQL.
        $request_method = RequestSanitization::text($raw_method, 16);

        if (is_string($request_method) && strtoupper($request_method) === 'POST') {
            $settings_post = $this->extract_request_payload($_POST, [ // phpcs:ignore WordPress.Security.NonceVerification.Missing -- FP: $_POST is only handed to per-field extraction here; no processing occurs before handle_save() verifies capability then the settings nonce on the extracted payload.
                self::NONCE_FIELD            => ['text', RequestSanitization::MAX_TOKEN_LENGTH],
                'enabled'                    => ['flag', 8],
                'failure_threshold'          => ['digits', 32],
                'observation_window'         => ['digits', 32],
                'lockout_tier0'              => ['digits', 32],
                'lockout_tier1'              => ['digits', 32],
                'lockout_tier2'              => ['digits', 32],
                'escalation_quiet_period'    => ['digits', 32],
                'trusted_proxies'            => ['proxies', TrustedProxyConfiguration::MAX_ENTRIES * (TrustedProxyConfiguration::MAX_ENTRY_LENGTH + 1)],
            ]);
            $hardening_post = $this->extract_request_payload($_POST, [ // phpcs:ignore WordPress.Security.NonceVerification.Missing -- FP: $_POST is only handed to per-field extraction here; no processing occurs before the hardening handler verifies capability then its dedicated nonce on the extracted payload.
                HardeningExecutionController::FINGERPRINT_FIELD => ['text', 128],
                HardeningExecutionController::CONTROL_FIELD     => ['text', 64],
                HardeningExecutionController::NONCE_FIELD       => ['text', RequestSanitization::MAX_TOKEN_LENGTH],
                ApplicationPasswordRemediationGate::CREDENTIAL_FIELD => ['text', 32],
                ApplicationPasswordRemediationGate::CONFIRM_FIELD    => ['text', 8],
            ]);
            $scan_post = $this->extract_request_payload($_POST, [ // phpcs:ignore WordPress.Security.NonceVerification.Missing -- FP: $_POST is only handed to per-field extraction here; no processing occurs before the scan controller verifies capability then the scan nonce on the extracted payload.
                ScanAdminController::FIELD_ACTION     => ['text', 32],
                ScanAdminController::NONCE_FIELD      => ['text', RequestSanitization::MAX_TOKEN_LENGTH],
                ScanAdminController::FIELD_RUN_ID     => ['text', 64],
                ScanAdminController::FIELD_FINDING_ID => ['text', 24],
                ScanAdminController::FIELD_REASON     => ['textarea', Finding::MAX_REVIEW_REASON_LENGTH],
            ]);

            if (array_key_exists(self::NONCE_FIELD, $settings_post)) {
                $result = $this->handle_save($settings_post);

                $errors  = $result['errors'];
                $message = $result['message'];
            } elseif ($this->hardening_actions !== null
                && HardeningAdminActionHandler::is_hardening_submission($hardening_post)
            ) {
                $result = $this->hardening_actions->handle($hardening_post, $this->nonce_verifier);

                if ($result->was_handled()) {
                    $hardening_notice = [
                        'code' => $result->notice_code(),
                        'kind' => $result->notice_kind(),
                    ];
                }
            } elseif ($this->scan_actions !== null
                && ScanAdminController::is_scan_submission($scan_post)
            ) {
                $result = $this->scan_actions->handle($scan_post, $this->nonce_verifier);

                if ($result->was_handled()) {
                    $scan_notice = [
                        'code' => $result->notice_code(),
                        'kind' => $result->notice_kind(),
                    ];
                }
            }
        }

        echo wp_kses(
            $this->render_overview($hardening_notice, $scan_notice),
            self::kses_allowlist()
        );
        echo wp_kses(
            $this->render_html($this->current_configuration(), $errors, $message),
            self::kses_allowlist()
        );
    }

    /**
     * Explicit allowlist for the settings-page output boundary.
     *
     * Covers every tag emitted by the overview and form pipelines
     * and their Free-packaged sub-renderers (status/policy/proxy/
     * activity/diagnostics/hardening/recovery/scan sections plus
     * the configuration form and core nonce fields): structural
     * headings and text, notices, lists, tables, links for scan
     * pagination, and bounded forms with inputs, selects, and the
     * proxy textarea. All dynamic text inside this HTML is already
     * escaped at construction (self::escape/escape_attr); the
     * allowlist preserves authorized markup while stripping
     * anything else. No script, style, iframe, object, embed, or
     * event-handler attributes are ever authorized.
     *
     * @return array<string,array<string,bool>>
     */
    public static function kses_allowlist(): array
    {
        return [
            'div'      => ['class' => true],
            'h1'       => [],
            'h2'       => [],
            'h3'       => [],
            'h4'       => [],
            'p'        => ['class' => true],
            'ul'       => [],
            'li'       => [],
            'strong'   => [],
            'em'       => [],
            'code'     => [],
            'br'       => [],
            'a'        => ['href' => true],
            'form'     => ['method' => true, 'action' => true],
            'label'    => ['for' => true],
            'input'    => [
                'type'        => true,
                'name'        => true,
                'value'       => true,
                'id'          => true,
                'class'       => true,
                'checked'     => true,
                'maxlength'   => true,
                'required'    => true,
                'placeholder' => true,
            ],
            'select'   => ['name' => true],
            'option'   => ['value' => true, 'selected' => true],
            'table'    => ['class' => true, 'role' => true],
            'thead'    => [],
            'tbody'    => [],
            'tr'       => [],
            'th'       => ['scope' => true],
            'td'       => [],
            'textarea' => [
                'id'    => true,
                'name'  => true,
                'rows'  => true,
                'cols'  => true,
                'class' => true,
            ],
        ];
    }

    /**
     * Read-only operational overview pipeline (M3.4): raw stored
     * settings → effective configuration + typed diagnostics, and a
     * bounded activity query that degrades to a generic notice on
     * failure. Read-side trouble never breaks the controls below
     * and never affects enforcement.
     *
     * @param array{code:string,kind:string}|null $hardening_notice Bounded
     *     feedback from a handled hardening submission, if any.
     * @param array{code:string,kind:string}|null $scan_notice Bounded
     *     feedback from a handled scan submission, if any.
     */
    public function render_overview(?array $hardening_notice = null, ?array $scan_notice = null): string
    {
        $stored = $this->read_stored_settings();
        $config = AuthenticationProtectionConfiguration::from_array($stored);

        $diagnostics = AuthenticationDiagnostics::evaluate($stored, $config, $this->repository !== null);

        $rows               = [];
        $activity_available = $this->repository !== null;

        if ($this->repository !== null) {
            try {
                $events = (new RecentAuthenticationActivity($this->repository))->recent();
            } catch (\Throwable $e) {
                error_log('Kumaro Shield: recent authentication activity is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.
                $events               = [];
                $activity_available = false;
            }

            if ($activity_available) {
                $presenter = new AuthenticationEventPresenter($this->time_formatter);

                foreach ($events as $event) {
                    $row = $presenter->present($event);

                    if ($row !== null) {
                        $rows[] = $row;
                    }
                }
            }
        }

        return $this->render_overview_html($config, $diagnostics, $rows, $activity_available, $this->hardening_assessments())
            . $this->hardening_operations_html($hardening_notice)
            . $this->scan_html($scan_notice)
            . $this->security_activity_html();
    }

    /**
     * Hardening operations view (M4.8 administration): one composed
     * read model rendered with the review/tracking forms and bounded
     * feedback. Read-only on GET; submissions were already handled
     * by render() before this runs. Absent when the page was built
     * without hardening composition, and degraded to a generic
     * notice on unexpected composition trouble — never raw errors.
     *
     * @param array{code:string,kind:string}|null $hardening_notice
     */
    private function hardening_operations_html(?array $hardening_notice): string
    {
        if ($this->hardening_view === null) {
            return '';
        }

        try {
            $overview = $this->hardening_view->overview();
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: hardening operations view is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.

            return '<p>' . self::escape('Hardening operations are temporarily unavailable.') . '</p>';
        }

        try {
            $rendered = (new HardeningAdminRenderer())->render(
                $overview,
                $hardening_notice
            );

            return $rendered . $this->pilot_action_html() . $this->application_passwords_html() . $this->login_errors_html();
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: hardening operations view is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.

            return '<p>' . self::escape('Hardening operations are temporarily unavailable.') . '</p>';
        }
    }

    /**
     * Limited pilot execution affordance (M4.9 pilot, M4.10
     * conflict visibility): at most one explicit confirmation
     * form for the pilot control, with a dedicated nonce and a
     * stale-state fingerprint — or, when the stored policy is
     * enabled but the effective state does not match it, an
     * informational conflict box with no execution affordance.
     * Absent without a provider, without authorization-gated
     * data, or when the control already meets policy. Read-only
     * on GET; the submission itself was already handled by
     * render().
     */
    private function pilot_action_html(): string
    {
        $provider = $this->hardening_pilot_provider;

        if ($provider === null) {
            return '';
        }

        try {
            $provided = call_user_func($provider);
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: pilot hardening action is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.

            return '';
        }

        if ($provided instanceof HardeningPilotConflict) {
            try {
                return (new HardeningPilotActionRenderer())->render_conflict($provided);
            } catch (\Throwable $e) {
                error_log('Kumaro Shield: pilot hardening action is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.

                return '';
            }
        }

        if (!$provided instanceof HardeningPilotAction) {
            return '';
        }

        try {
            return (new HardeningPilotActionRenderer())->render(
                $provided,
                $this->hardening_nonce(HardeningExecutionController::PILOT_NONCE_ACTION)
            );
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: pilot hardening action is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.

            return '';
        }
    }

    /**
     * Credential-aware Application Password affordance (M4.12
     * second automatic control): at most one explicit
     * confirmation form with the reviewed credential class, a
     * stronger confirmation when credentials are known, an
     * informational conflict box when stored intent lacks
     * effective state, or an informational blocked box on
     * multisite and unknown credentials. Absent without a
     * provider, without authorization-gated data, or when the
     * control already meets policy. Read-only on GET; the
     * submission itself was already handled by render().
     */
    private function application_passwords_html(): string
    {
        $provider = $this->hardening_app_passwords_provider;

        if ($provider === null) {
            return '';
        }

        try {
            $provided = call_user_func($provider);
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: application password hardening action is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.

            return '';
        }

        if ($provided instanceof HardeningPilotConflict) {
            try {
                return (new ApplicationPasswordActionRenderer())->render_conflict($provided);
            } catch (\Throwable $e) {
                error_log('Kumaro Shield: application password hardening action is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.

                return '';
            }
        }

        if ($provided instanceof ApplicationPasswordBlocked) {
            try {
                return (new ApplicationPasswordActionRenderer())->render_blocked($provided);
            } catch (\Throwable $e) {
                error_log('Kumaro Shield: application password hardening action is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.

                return '';
            }
        }

        if (!$provided instanceof ApplicationPasswordAction) {
            return '';
        }

        try {
            return (new ApplicationPasswordActionRenderer())->render_action(
                $provided,
                $this->hardening_nonce(HardeningExecutionController::PILOT_NONCE_ACTION)
            );
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: application password hardening action is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.

            return '';
        }
    }

    /**
     * Generic login message affordance (M4.15 third automatic
     * control): at most one explicit confirmation form, an
     * informational conflict box when stored intent lacks
     * effective state, or an informational blocked box on
     * multisite. Absent without a provider, without
     * authorization-gated data, or when the control already
     * meets policy. Read-only on GET; the submission itself
     * was already handled by render().
     */
    private function login_errors_html(): string
    {
        $provider = $this->hardening_login_errors_provider;

        if ($provider === null) {
            return '';
        }

        try {
            $provided = call_user_func($provider);
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: login error disclosure hardening action is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.

            return '';
        }

        if ($provided instanceof HardeningPilotConflict) {
            try {
                return (new LoginErrorDisclosureActionRenderer())->render_conflict($provided);
            } catch (\Throwable $e) {
                error_log('Kumaro Shield: login error disclosure hardening action is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.

                return '';
            }
        }

        if ($provided instanceof LoginErrorDisclosureBlocked) {
            try {
                return (new LoginErrorDisclosureActionRenderer())->render_blocked($provided);
            } catch (\Throwable $e) {
                error_log('Kumaro Shield: login error disclosure hardening action is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.

                return '';
            }
        }

        if (!$provided instanceof LoginErrorDisclosureAction) {
            return '';
        }

        try {
            return (new LoginErrorDisclosureActionRenderer())->render_action(
                $provided,
                $this->hardening_nonce(HardeningExecutionController::PILOT_NONCE_ACTION)
            );
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: login error disclosure hardening action is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.

            return '';
        }
    }

    private function hardening_nonce(string $action): string
    {
        try {
            $nonce = call_user_func($this->hardening_nonce_factory, $action);
        } catch (\Throwable $e) {
            return '';
        }

        return is_string($nonce) ? $nonce : '';
    }

    /**
     * Per-field intake extraction for one request family
     * (CTO-RC09-03). Order per recognized field: establish raw
     * presence, reject unexpected types/shapes and overlong raw
     * values WITHOUT unslashing, unslash the selected scalar
     * exactly once, then allowlist-sanitize via pick() before
     * any handler runs. Unexpected arrays are never recursively
     * unslashed; they become the null present-but-invalid marker
     * pick() already fails closed on. Unknown and
     * foreign-family keys never enter the extracted payload.
     *
     * @param array<mixed> $request Slashed $_POST or $_GET values.
     * @param array<string,array{0:string,1:int}> $spec Field => [kind, max length].
     * @return array<string,mixed> Extracted payload (spec keys only).
     */
    private function extract_request_payload(array $request, array $spec): array
    {
        $unslashed = [];

        foreach ($spec as $field => $definition) {
            if (!array_key_exists($field, $request)) {
                continue;
            }

            $value       = $request[$field];
            $max_length  = $definition[1] > 0 ? $definition[1] : RequestSanitization::MAX_TOKEN_LENGTH;

            if (!is_string($value) && !is_int($value)) {
                // Unexpected shape (array/object/bool/float/null):
                // never unslashed, never inspected further.
                $unslashed[$field] = $value;

                continue;
            }

            if (strlen((string) $value) > $max_length) {
                // Overlong raw transport value: fail closed to the
                // null marker without unslashing first.
                $unslashed[$field] = null;

                continue;
            }

            $unslashed[$field] = function_exists('wp_unslash') ? wp_unslash((string) $value) : $value;
        }

        return RequestSanitization::pick($unslashed, $spec);
    }

    /**
     * Scan status + findings section (WP1-A administration).
     * Absent when the page was built without scan composition;
     * degraded to a generic notice on unexpected trouble —
     * never raw errors. GET carries display filters only.
     *
     * @param array{code:string,kind:string}|null $scan_notice
     */
    private function scan_html(?array $scan_notice): string
    {
        if ($this->scan_view === null) {
            return '';
        }

        $get = $this->extract_request_payload($_GET, [ // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- FP: read-only $_GET display filters for the scan summary; no state change, so nonces are correctly not required for this read.
            'kss_finding_status'  => ['text', 32],
            'kss_finding_source'  => ['text', 32],
            'kss_finding_offset'  => ['digits', 255],
        ]);

        try {
            $summary = $this->scan_view->summary($get);
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: scan status view is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.

            return '<p>' . self::escape('Scan status is temporarily unavailable.') . '</p>';
        }

        try {
            return (new ScanAdminRenderer())->render_summary(
                $summary,
                $this->scan_nonce(ScanAdminController::NONCE_ACTION),
                $this->time_formatter,
                self::MENU_SLUG,
                $scan_notice
            );
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: scan status view is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.

            return '<p>' . self::escape('Scan status is temporarily unavailable.') . '</p>';
        }
    }

    /**
     * Unified security activity section (WP1-B: F-29 basic
     * WAF/abuse/scan surfacing). Read-only over the shared
     * event repository with allowlisted GET filters; degraded
     * to a generic notice when the repository is absent or
     * unreadable — never raw errors.
     */
    private function security_activity_html(): string
    {
        $get = $this->extract_request_payload($_GET, [ // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- FP: read-only $_GET display filters for security activity; no state change, so nonces are correctly not required for this read.
            'kss_activity_family' => ['text', 32],
            'kss_activity_limit'  => ['text', 8],
        ]);

        $family = RequestSanitization::text(
            isset($get['kss_activity_family']) ? $get['kss_activity_family'] : null,
            32
        );

        if ($family !== SecurityActivityQuery::FAMILY_ALL
            && $family !== SecurityActivityQuery::FAMILY_WAF
            && $family !== SecurityActivityQuery::FAMILY_ABUSE
            && $family !== SecurityActivityQuery::FAMILY_SCAN
        ) {
            $family = SecurityActivityQuery::FAMILY_ALL;
        }

        $raw_limit = isset($get['kss_activity_limit']) ? $get['kss_activity_limit'] : null;

        if (is_int($raw_limit)) {
            $raw_limit = (string) $raw_limit;
        } else {
            $raw_limit = RequestSanitization::text($raw_limit, 8);
        }

        $limit = SecurityActivityQuery::RECENT_EVENT_LIMIT;

        if ($raw_limit === '10') {
            $limit = 10;
        } elseif ($raw_limit === '50') {
            $limit = 50;
        }

        $rows      = [];
        $available = $this->repository !== null;

        if ($this->repository !== null) {
            try {
                $events = (new SecurityActivityQuery($this->repository, $family, $limit))->recent();
            } catch (\Throwable $e) {
                error_log('Kumaro Shield: security activity is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.
                $events    = [];
                $available = false;
            }

            if ($available) {
                $presenter = new SecurityActivityPresenter($this->time_formatter);

                foreach ($events as $event) {
                    $row = $presenter->present($event);

                    if ($row !== null) {
                        $rows[] = $row;
                    }
                }
            }
        }

        try {
            return (new SecurityActivityRenderer())->render_section(
                $rows,
                $family,
                $limit,
                $available,
                self::MENU_SLUG
            );
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: security activity view is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.

            return '<p>' . self::escape('Security activity is temporarily unavailable.') . '</p>';
        }
    }

    private function scan_nonce(string $action): string
    {
        try {
            $nonce = call_user_func($this->scan_nonce_factory, $action);
        } catch (\Throwable $e) {
            return '';
        }

        return is_string($nonce) ? $nonce : '';
    }

    /**
     * Read-only hardening assessments for the overview (M4.1
     * detection): bounded local-state reads through the hardening
     * service, composed with live WordPress state. Never throws —
     * composition trouble yields an empty section rather than
     * breaking the page, and assessment itself performs no
     * database, option, or filesystem writes.
     *
     * @return HardeningAssessment[]
     */
    private function hardening_assessments(): array
    {
        try {
            return HardeningCatalog::create_service()->assess_all();
        } catch (\Throwable $e) {
            return [];
        }
    }

    /**
     * @param HardeningAssessment[] $assessments
     */
    private function hardening_html(array $assessments): string
    {
        $plans = [];

        try {
            $plans = HardeningRemediationCatalog::planning_service()->plan_all($assessments);
        } catch (\Throwable $e) {
            $plans = [];
        }

        return (new HardeningStatusRenderer())->render_section($assessments)
            . (new HardeningRemediationPlanRenderer())->render_section(
                $plans,
                HardeningAutomaticExecutionPolicy::pilot_default()->count() > 0
            );
    }

    /**
     * Pure escaped overview HTML (testable without WordPress or I/O).
     * Shows only the effective validated configuration (never raw
     * option contents), allowlisted activity rows, and typed
     * diagnostics — never raw JSON, headers, SQL, or paths.
     *
     * @param AuthenticationDiagnostic[] $diagnostics
     * @param array<int,array{title:string,severity:string,occurred_at:string,source_ip:string|null,detail:string|null}> $rows
     * @param HardeningAssessment[] $hardening
     */
    public function render_overview_html(
        AuthenticationProtectionConfiguration $config,
        array $diagnostics,
        array $rows,
        bool $activity_available,
        array $hardening = []
    ): string {
        $html = '<div class="wrap">';
        $html .= '<h1>' . self::escape('Kumaro Shield') . '</h1>';

        // The Wordfence feed pipeline is intentionally not connected to
        // production until provider response compatibility and supported
        // runtime/database gates are qualified. Make its inactive state
        // explicit so administrators cannot infer protection is active.
        $html .= '<h2>' . self::escape('Vulnerability Intelligence') . '</h2>';
        $html .= '<p><strong>' . self::escape('Not available in this release') . '</strong></p>';
        $html .= '<p>' . self::escape('Automated checks for known vulnerabilities in WordPress core, plugins and themes are not available in this release.') . '</p>';

        $html .= '<h2>' . self::escape('Authentication Protection') . '</h2>';
        $html .= $this->status_html($config);
        $html .= $this->policy_html($config);
        $html .= $this->proxy_status_html($config);
        $html .= $this->activity_html($rows, $activity_available);
        $html .= $this->diagnostics_html($diagnostics);
        $html .= $this->hardening_html($hardening);
        $html .= $this->recovery_html();
        $html .= '</div>';

        return $html;
    }

    /**
     * Raw stored payload for fallback visibility (untrusted; only
     * ever validated, never displayed). Read failures yield empty
     * settings so safe defaults apply silently.
     *
     * @return mixed
     */
    private function read_stored_settings()
    {
        try {
            return call_user_func($this->option_reader, WordPressConfiguration::OPTION_NAME);
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: protection settings unreadable; using safe defaults.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view/section stays visible in the server log.

            return [];
        }
    }

    private function status_html(AuthenticationProtectionConfiguration $config): string
    {
        $html = '<h3>' . self::escape('Protection Status') . '</h3>';

        if ($config->enabled()) {
            $html .= '<p><strong>' . self::escape('Authentication Protection: Enabled') . '</strong></p>';
            $html .= '<p>' . self::escape('Failed-login monitoring by source address and temporary lockouts are active. This covers authentication abuse only — it is not malware, firewall, or whole-site protection.') . '</p>';
        } else {
            $html .= '<p><strong>' . self::escape('Authentication Protection: Disabled') . '</strong></p>';
            $html .= '<p>' . self::escape('Kumaro Shield is not currently tracking or enforcing authentication abuse protection. Ordinary WordPress authentication is unaffected.') . '</p>';
        }

        return $html;
    }

    private function policy_html(AuthenticationProtectionConfiguration $config): string
    {
        $durations = $config->lockout_durations();
        $tiers     = AuthenticationEventPresenter::human_duration($durations[0])
            . ' → ' . AuthenticationEventPresenter::human_duration($durations[1])
            . ' → ' . AuthenticationEventPresenter::human_duration($durations[2]);

        $html = '<h3>' . self::escape('Configuration') . '</h3>';
        $html .= '<p>' . self::escape('Current settings in effect (a default is used for any invalid saved value):') . '</p>';
        $html .= '<ul>';
        $html .= '<li>' . self::escape(sprintf('Failure threshold: %d attempts', $config->failure_threshold())) . '</li>';
        $html .= '<li>' . self::escape(sprintf('Observation window: %s', AuthenticationEventPresenter::human_duration($config->observation_window_seconds()))) . '</li>';
        $html .= '<li>' . self::escape(sprintf('Temporary lockouts: %s', $tiers)) . '</li>';
        $html .= '<li>' . self::escape(sprintf('Escalation quiet period: %s', AuthenticationEventPresenter::human_duration($config->escalation_quiet_period_seconds()))) . '</li>';
        $html .= '</ul>';

        return $html;
    }

    private function proxy_status_html(AuthenticationProtectionConfiguration $config): string
    {
        $entries = $config->trusted_proxies()->entries();

        $html = '<h3>' . self::escape('Trusted Proxy Status') . '</h3>';

        if (count($entries) === 0) {
            $html .= '<p>' . self::escape('No trusted proxies configured.') . '</p>';
            $html .= '<p>' . self::escape('Kumaro Shield uses the connection address reported directly by the server. Forwarded client-address headers are ignored.') . '</p>';

            return $html;
        }

        $html .= '<p>' . self::escape(sprintf('Trusted proxy configuration active (%d %s).', count($entries), count($entries) === 1 ? 'entry' : 'entries')) . '</p>';
        $html .= '<ul>';

        foreach ($entries as $entry) {
            $html .= '<li><code>' . self::escape($entry) . '</code></li>';
        }

        $html .= '</ul>';
        $html .= '<p>' . self::escape('Only X-Forwarded-For is ever read, and only when the direct connection peer is listed above. Request headers themselves are never shown here.') . '</p>';

        return $html;
    }

    /**
     * @param array<int,array{title:string,severity:string,occurred_at:string,source_ip:string|null,detail:string|null}> $rows
     */
    private function activity_html(array $rows, bool $activity_available): string
    {
        $html = '<h3>' . self::escape('Recent Authentication Security Activity') . '</h3>';
        $html .= '<p>' . self::escape(sprintf('Newest first, at most %d recent authentication events.', RecentAuthenticationActivity::RECENT_EVENT_LIMIT)) . '</p>';

        if (!$activity_available) {
            $html .= '<p>' . self::escape('Recent authentication activity is temporarily unavailable.') . '</p>';

            return $html;
        }

        if (count($rows) === 0) {
            $html .= '<p>' . self::escape('No recent authentication protection activity.') . '</p>';

            return $html;
        }

        $html .= '<ul>';

        foreach ($rows as $row) {
            $line = $row['title'] . ' — ' . $row['severity'] . ' — ' . $row['occurred_at'];

            if ($row['source_ip'] !== null) {
                $line .= ' — ' . $row['source_ip'];
            }

            if ($row['detail'] !== null) {
                $line .= ' — ' . $row['detail'];
            }

            $html .= '<li>' . self::escape($line) . '</li>';
        }

        $html .= '</ul>';

        return $html;
    }

    /**
     * @param AuthenticationDiagnostic[] $diagnostics
     */
    private function diagnostics_html(array $diagnostics): string
    {
        $html = '<h3>' . self::escape('Operational Diagnostics') . '</h3>';

        if (count($diagnostics) === 0) {
            $html .= '<p>' . self::escape('No operational issues detected.') . '</p>';

            return $html;
        }

        foreach ($diagnostics as $diagnostic) {
            $label = $diagnostic->is_warning() ? 'Warning' : 'Notice';
            $html .= '<div class="notice notice-' . ($diagnostic->is_warning() ? 'warning' : 'info') . '"><p><strong>'
                . self::escape($label . ': ') . '</strong>'
                . self::escape($diagnostic->message()) . '</p></div>';
        }

        return $html;
    }

    private function recovery_html(): string
    {
        $html = '<h3>' . self::escape('Recovery') . '</h3>';
        $html .= '<p>' . self::escape('Emergency recovery: if legitimate logins are ever denied, deactivate Kumaro Shield through ordinary WordPress or server administration (for example by deactivating or renaming the plugin directory). There is no bypass URL, cookie, or hidden endpoint.') . '</p>';

        return $html;
    }

    /**
     * Pure escaped HTML for the settings form (testable without WP).
     * Never emits raw option values, request data, or forwarded headers.
     *
     * @param array<int,string> $errors
     */
    public function render_html(
        AuthenticationProtectionConfiguration $config,
        array $errors = [],
        string $message = ''
    ): string {
        $durations = $config->lockout_durations();
        $proxies   = implode("\n", $config->trusted_proxies()->entries());

        $html = '<div class="wrap">';
        $html .= '<h1>' . self::escape('Kumaro Shield') . '</h1>';
        $html .= '<p>' . self::escape('Authentication protection: temporary source lockout for repeated failed logins. Nothing here is permanent; every denial expires automatically.') . '</p>';

        if ($message !== '') {
            $html .= '<div class="notice notice-success"><p>' . self::escape($message) . '</p></div>';
        }

        foreach ($errors as $error) {
            $html .= '<div class="notice notice-error"><p>' . self::escape($error) . '</p></div>';
        }

        $html .= '<form method="post" action="">';
        $html .= self::nonce_field();

        $html .= '<table class="form-table" role="presentation"><tbody>';

        $html .= '<tr><th scope="row">' . self::escape('Enable Authentication Protection') . '</th><td>';
        $html .= '<label><input type="checkbox" name="enabled" value="1"' . ($config->enabled() ? ' checked="checked"' : '') . ' /> ';
        $html .= self::escape('Enabled (default on; when off, no tracking, no lockouts, no protection events)') . '</label>';
        $html .= '</td></tr>';

        $html .= self::number_row('Failure Threshold', 'failure_threshold', $config->failure_threshold(), 'Failed logins from one address within the window that start a lockout. Allowed 2–20 (default 5).');
        $html .= self::number_row('Observation Window (seconds)', 'observation_window', $config->observation_window_seconds(), 'Sliding window for counting failures. Allowed 60–3600 (default 900).');
        $html .= self::number_row('Base Lockout (seconds)', 'lockout_tier0', $durations[0], 'First lockout duration. Allowed 60–86400 (default 300). Must stay base <= escalated <= maximum.');
        $html .= self::number_row('Escalated Lockout (seconds)', 'lockout_tier1', $durations[1], 'Second lockout within the quiet period. Allowed 60–86400 (default 900).');
        $html .= self::number_row('Maximum Lockout (seconds)', 'lockout_tier2', $durations[2], 'Hard maximum for further repeats. Allowed 60–86400 (default 3600); never permanent.');
        $html .= self::number_row('Escalation Quiet Period (seconds)', 'escalation_quiet_period', $config->escalation_quiet_period_seconds(), 'Repeats within this window escalate; older history decays to base. Allowed 3600–2592000 (default 86400).');

        $html .= '<tr><th scope="row"><label for="kumaro-shield-proxies">' . self::escape('Trusted Proxy Networks') . '</label></th><td>';
        $html .= '<textarea id="kumaro-shield-proxies" name="trusted_proxies" rows="4" cols="50" class="large-text code">' . self::escape($proxies) . '</textarea>';
        $html .= '<p class="description">' . self::escape('One exact IP or CIDR per line (max 32). Empty means only the direct connection address is used. Only X-Forwarded-For is ever read, and only when the direct peer is listed here. Private addresses are not trusted automatically.') . '</p>';
        $html .= '</td></tr>';

        $html .= '</tbody></table>';
        $html .= '<p class="submit"><input type="submit" class="button button-primary" value="' . self::escape_attr('Save Protection Settings') . '" /></p>';
        $html .= '</form>';

        $html .= '<p class="description">' . self::escape('Emergency recovery: if legitimate logins are ever denied, deactivate Kumaro Shield through ordinary WordPress or server administration (for example by deactivating or renaming the plugin directory). There is no bypass URL, cookie, or hidden endpoint.') . '</p>';
        $html .= '</div>';

        return $html;
    }

    /**
     * Normalize raw form submission into typed candidate values.
     * Numeric strings become integers; proxy textarea splits into
     * lines; unknown fields are dropped (never persisted).
     *
     * @param array<mixed> $post
     * @return array<string,mixed>
     */
    public static function normalize_submission(array $post): array
    {
        $submitted = [];

        if (!array_key_exists('enabled', $post)) {
            // Absent is the legitimate unchecked-checkbox state.
            $submitted['enabled'] = false;
        } elseif ($post['enabled'] === '1' || $post['enabled'] === 1 || $post['enabled'] === true) {
            $submitted['enabled'] = true;
        } elseif ($post['enabled'] === false) {
            // Explicit programmatic false (direct callers only;
            // extracted intake payloads carry '1' or a null marker).
            $submitted['enabled'] = false;
        } else {
            // Present-but-invalid (null extraction marker or any
            // malformed value): force atomic validation failure.
            // An invalid checkbox must never silently disable
            // protection (CTO item 9).
            $submitted['enabled'] = null;
        }

        $tiers = [];

        foreach (['lockout_tier0', 'lockout_tier1', 'lockout_tier2'] as $tier_key) {
            if (array_key_exists($tier_key, $post)) {
                $tiers[] = self::normalize_integer(isset($post[$tier_key]) ? $post[$tier_key] : null);
            }
        }

        foreach (['failure_threshold', 'observation_window', 'escalation_quiet_period'] as $key) {
            if (array_key_exists($key, $post)) {
                $submitted[$key] = self::normalize_integer(isset($post[$key]) ? $post[$key] : null);
            }
        }

        if (count($tiers) === 3) {
            $submitted['lockout_durations'] = $tiers;
        } elseif (array_key_exists('lockout_tier0', $post)
            || array_key_exists('lockout_tier1', $post)
            || array_key_exists('lockout_tier2', $post)) {
            // Partial tier submission: keep raw count so validation
            // rejects it instead of silently completing it.
            $submitted['lockout_durations'] = $tiers;
        }

        if (array_key_exists('trusted_proxies', $post)) {
            $raw = isset($post['trusted_proxies']) ? $post['trusted_proxies'] : null;

            if (is_string($raw) && RequestSanitization::proxies_are_clean($raw)) {
                // Extracted payloads arrive canonical (LF only,
                // control-free) from pick('proxies'); direct
                // callers pass the same gate here so unauthorized
                // bytes can never be trimmed into valid entries
                // (CTO-RC09-01/02). Lone CR never reaches the
                // split: the gate rejects it outright.
                $lines   = explode("\n", str_replace("\r\n", "\n", $raw));
                $entries = [];

                foreach ($lines as $line) {
                    $trimmed = trim($line, " \t");

                    if ($trimmed !== '') {
                        $entries[] = $trimmed;
                    }
                }

                $submitted['trusted_proxies'] = $entries;
            } else {
                // Non-string, null marker, or control-byte-bearing
                // input passes through untouched so validation
                // rejects the whole submission atomically.
                $submitted['trusted_proxies'] = $raw;
            }
        }

        return $submitted;
    }

    /**
     * @param mixed $value
     * @return mixed Integer when cleanly numeric and representable,
     *               raw value otherwise (validation then rejects).
     */
    private static function normalize_integer($value)
    {
        if (is_int($value)) {
            return $value;
        }

        if (is_string($value) && preg_match('/^-?\d+$/', trim($value)) === 1) {
            $digits = trim($value);

            // CTO-RC09-05: prove platform representability BEFORE
            // casting. Oversized digit strings return untouched
            // so domain validation rejects them; they never
            // saturate into PHP_INT_MAX/MIN through coercion.
            if (!self::digits_representable($digits)) {
                return $value;
            }

            return (int) $digits;
        }

        return $value;
    }

    /**
     * Platform-aware signed-integer representability for a
     * `-?\d+` string, using PHP_INT_MAX/PHP_INT_MIN string bounds.
     */
    private static function digits_representable(string $digits): bool
    {
        $negative = strpos($digits, '-') === 0;
        $body     = ltrim($negative ? substr($digits, 1) : $digits, '0');

        if ($body === '') {
            return true;
        }

        $bound = $negative ? substr((string) PHP_INT_MIN, 1) : (string) PHP_INT_MAX;

        if (strlen($body) !== strlen($bound)) {
            return strlen($body) < strlen($bound);
        }

        return strcmp($body, $bound) <= 0;
    }

    private static function number_row(string $label, string $name, int $value, string $help): string
    {
        return '<tr><th scope="row"><label for="kumaro-shield-'
            . self::escape_attr($name) . '">'
            . self::escape($label) . '</label></th><td>'
            . '<input id="kumaro-shield-' . self::escape_attr($name) . '" name="' . self::escape_attr($name) . '" type="number" value="' . self::escape_attr((string) $value) . '" class="small-text" />'
            . '<p class="description">' . self::escape($help) . '</p>'
            . '</td></tr>';
    }

    private static function nonce_field(): string
    {
        if (function_exists('wp_nonce_field')) {
            ob_start();
            wp_nonce_field(self::NONCE_ACTION, self::NONCE_FIELD);
            $field = ob_get_clean();

            return is_string($field) ? $field : '';
        }

        return '';
    }

    private static function escape(string $text): string
    {
        if (function_exists('esc_html')) {
            return esc_html($text);
        }

        return htmlspecialchars($text, ENT_QUOTES, 'UTF-8');
    }

    private static function escape_attr(string $text): string
    {
        if (function_exists('esc_attr')) {
            return esc_attr($text);
        }

        return htmlspecialchars($text, ENT_QUOTES, 'UTF-8');
    }
}
