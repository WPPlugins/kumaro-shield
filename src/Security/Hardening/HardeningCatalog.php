<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening;

use Kumaro\Shield\Security\Hardening\Inspector\CoreAutomaticUpdatesInspector;
use Kumaro\Shield\Security\Hardening\Inspector\DebugDisplayInspector;
use Kumaro\Shield\Security\Hardening\Inspector\EnvironmentTypeInspector;
use Kumaro\Shield\Security\Hardening\Inspector\FileEditingInspector;
use Kumaro\Shield\Security\Hardening\Inspector\HardeningInspector;
use Kumaro\Shield\Security\Hardening\Inspector\ApplicationPasswordsInspector;
use Kumaro\Shield\Security\Hardening\Inspector\LoginErrorDisclosureInspector;
use Kumaro\Shield\Security\Hardening\Inspector\XmlRpcInspector;

/**
 * Default hardening composition root (M4.1 detection foundation).
 *
 * Declares the initial control set explicitly — five safely
 * detectable, broadly applicable controls — together with their
 * desired policy and matching inspectors. No discovery, no
 * reflection, no class-string plugin system: every entry is
 * constructed here, in a fixed order, from literals.
 *
 * Initial controls:
 * - debug_display: on-screen debug output stays off.
 * - file_editing: the built-in file editor stays disabled.
 * - core_auto_updates: core automatic updates stay enabled.
 * - xmlrpc_interface: XML-RPC methods requiring
 *   authentication stay disabled (the historical machine
 *   identifier; its supported M4 control semantics are
 *   limited to authenticated XML-RPC methods — never the
 *   whole endpoint, pingbacks, or custom methods).
 * - environment_type: the environment type stays production.
 * - application_passwords: Application Password authentication
 *   stays unavailable (the M4.12 second automatic control;
 *   existing credentials are preserved and normal password
 *   login is unaffected).
 * - login_error_disclosure: failed-login messages on the
 *   standard login form stay generic (the M4.15 third
 *   automatic control; successful logins are unaffected).
 */
final class HardeningCatalog
{
    public const CONTROL_DEBUG_DISPLAY   = 'debug_display';
    public const CONTROL_FILE_EDITING    = 'file_editing';
    public const CONTROL_CORE_AUTO_UPDATES = 'core_auto_updates';
    public const CONTROL_XMLRPC          = 'xmlrpc_interface';
    public const CONTROL_ENVIRONMENT     = 'environment_type';
    public const CONTROL_APPLICATION_PASSWORDS = 'application_passwords';
    public const CONTROL_LOGIN_ERROR_DISCLOSURE = 'login_error_disclosure';

    public const DESIRED_DEBUG_DISPLAY_OFF      = 'debug_display_off';
    public const DESIRED_FILE_EDITING_DISABLED  = 'file_editing_disabled';
    public const DESIRED_CORE_AUTO_UPDATES_ON   = 'core_auto_updates_enabled';
    public const DESIRED_XMLRPC_DISABLED        = 'authenticated_xmlrpc_disabled';
    public const DESIRED_ENVIRONMENT_PRODUCTION = 'environment_production';
    public const DESIRED_APPLICATION_PASSWORDS_DISABLED = 'application_passwords_disabled';
    public const DESIRED_GENERIC_LOGIN_ERRORS = 'generic_login_errors';

    /**
     * The initial control set in assessment order.
     *
     * @return HardeningControl[]
     */
    public static function controls(): array
    {
        return [
            HardeningControl::create(
                self::CONTROL_DEBUG_DISPLAY,
                'Debug display exposure',
                'Whether WordPress shows debug output on screen.',
                HardeningCategory::INFORMATION_EXPOSURE,
                HardeningSeverity::HIGH
            ),
            HardeningControl::create(
                self::CONTROL_FILE_EDITING,
                'File editing',
                'Whether the built-in WordPress file editor is available.',
                HardeningCategory::FILESYSTEM,
                HardeningSeverity::MEDIUM
            ),
            HardeningControl::create(
                self::CONTROL_CORE_AUTO_UPDATES,
                'Core automatic updates',
                'Whether WordPress installs core updates automatically.',
                HardeningCategory::WORDPRESS_CORE,
                HardeningSeverity::HIGH
            ),
            HardeningControl::create(
                self::CONTROL_XMLRPC,
                'Authenticated XML-RPC methods',
                'Whether XML-RPC methods that require authentication are enabled. This control governs authenticated methods only. It does not disable every XML-RPC method or the XML-RPC endpoint itself.',
                HardeningCategory::AUTHENTICATION,
                HardeningSeverity::MEDIUM
            ),
            HardeningControl::create(
                self::CONTROL_ENVIRONMENT,
                'Application environment',
                'Whether WordPress runs with a production environment type.',
                HardeningCategory::APPLICATION,
                HardeningSeverity::LOW
            ),
            HardeningControl::create(
                self::CONTROL_APPLICATION_PASSWORDS,
                'Disable Application Password authentication',
                'Whether Application Password authentication is unavailable. WordPress stops accepting Application Password credentials for REST and XML-RPC authentication. Existing credentials are preserved and can work again when Application Password authentication is re-enabled. Normal WordPress password login is unaffected.',
                HardeningCategory::AUTHENTICATION,
                HardeningSeverity::MEDIUM
            ),
            HardeningControl::create(
                self::CONTROL_LOGIN_ERROR_DISCLOSURE,
                'Generic login failure messages',
                'Whether failed logins on the standard login form show the same generic message. WordPress shows the same generic message for unknown usernames and incorrect passwords on the standard login form. Successful logins are unaffected.',
                HardeningCategory::AUTHENTICATION,
                HardeningSeverity::LOW
            ),
        ];
    }

    public static function default_policy(): HardeningPolicy
    {
        return new HardeningPolicy([
            HardeningControlPolicy::create(self::CONTROL_DEBUG_DISPLAY, self::DESIRED_DEBUG_DISPLAY_OFF),
            HardeningControlPolicy::create(self::CONTROL_FILE_EDITING, self::DESIRED_FILE_EDITING_DISABLED),
            HardeningControlPolicy::create(self::CONTROL_CORE_AUTO_UPDATES, self::DESIRED_CORE_AUTO_UPDATES_ON),
            HardeningControlPolicy::create(self::CONTROL_XMLRPC, self::DESIRED_XMLRPC_DISABLED),
            HardeningControlPolicy::create(self::CONTROL_ENVIRONMENT, self::DESIRED_ENVIRONMENT_PRODUCTION),
            HardeningControlPolicy::create(self::CONTROL_APPLICATION_PASSWORDS, self::DESIRED_APPLICATION_PASSWORDS_DISABLED),
            HardeningControlPolicy::create(self::CONTROL_LOGIN_ERROR_DISCLOSURE, self::DESIRED_GENERIC_LOGIN_ERRORS),
        ]);
    }

    /**
     * One inspector per control, in control order.
     *
     * @return HardeningInspector[]
     */
    public static function inspectors(HardeningEnvironment $environment): array
    {
        $policy = self::default_policy();

        $for = static function (string $control_id) use ($policy): HardeningControlPolicy {
            $desired = $policy->desired_state_for($control_id);

            if ($desired === null) {
                throw new \LogicException(
                    sprintf('Hardening catalog has no policy for control "%s".', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }

            return HardeningControlPolicy::create($control_id, $desired);
        };

        $controls = [];

        foreach (self::controls() as $control) {
            $controls[$control->id()] = $control;
        }

        return [
            new DebugDisplayInspector($controls[self::CONTROL_DEBUG_DISPLAY], $for(self::CONTROL_DEBUG_DISPLAY), $environment),
            new FileEditingInspector($controls[self::CONTROL_FILE_EDITING], $for(self::CONTROL_FILE_EDITING), $environment),
            new CoreAutomaticUpdatesInspector($controls[self::CONTROL_CORE_AUTO_UPDATES], $for(self::CONTROL_CORE_AUTO_UPDATES), $environment),
            new XmlRpcInspector($controls[self::CONTROL_XMLRPC], $for(self::CONTROL_XMLRPC), $environment),
            new EnvironmentTypeInspector($controls[self::CONTROL_ENVIRONMENT], $for(self::CONTROL_ENVIRONMENT), $environment),
            new ApplicationPasswordsInspector($controls[self::CONTROL_APPLICATION_PASSWORDS], $for(self::CONTROL_APPLICATION_PASSWORDS), $environment),
            new LoginErrorDisclosureInspector($controls[self::CONTROL_LOGIN_ERROR_DISCLOSURE], $for(self::CONTROL_LOGIN_ERROR_DISCLOSURE), $environment),
        ];
    }

    /**
     * Registry pre-filled with the initial controls, sealed.
     */
    public static function registry(): HardeningControlRegistry
    {
        $registry = new HardeningControlRegistry();

        foreach (self::controls() as $control) {
            $registry->register($control);
        }

        $registry->seal();

        return $registry;
    }

    /**
     * Ready-to-assess service. A null environment uses live
     * WordPress state; tests pass an explicit double instead.
     */
    public static function create_service(?HardeningEnvironment $environment = null): HardeningAssessmentService
    {
        $environment = $environment !== null ? $environment : new WordPressHardeningEnvironment();

        return new HardeningAssessmentService(
            self::registry(),
            self::default_policy(),
            self::inspectors($environment)
        );
    }

    private function __construct()
    {
    }
}
