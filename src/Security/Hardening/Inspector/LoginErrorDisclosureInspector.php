<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Inspector;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;
use Kumaro\Shield\Security\Hardening\HardeningInspectionException;

/**
 * Login error disclosure inspector (M4.15 third automatic
 * control).
 *
 * Desired posture is a generic failed-login message on the
 * standard WordPress login form. Detection reads the
 * effective WordPress state only, in the same two stages the
 * runtime composes: a synthetic, non-user-specific WP_Error
 * probe through the login-branch wp_login_errors seam,
 * rendered exactly the way core's login header renders
 * failure errors, then classified through the rendered
 * login_errors seam. Exactly the Kumaro generic message reads
 * as generic, survival of the probe marker reads as specific,
 * and any other transformation reads as unknown rather than
 * guessed. This control never alters authentication outcomes,
 * and nothing here authenticates anything.
 */
final class LoginErrorDisclosureInspector extends BaseHardeningInspector
{
    public const CURRENT_SPECIFIC = 'specific_login_errors';
    public const CURRENT_GENERIC  = 'generic_login_errors';
    public const CURRENT_UNKNOWN  = 'unknown';

    /**
     * Synthetic probe code and message: deterministic,
     * unmistakably specific, and free of usernames, emails,
     * and real authentication data.
     */
    public const PROBE_CODE    = 'invalid_username';
    public const PROBE_MESSAGE = '<strong>Error:</strong> The username kumaro-shield-specific-probe is not registered on this site.';

    /**
     * Probe marker identifying surviving specific output at
     * any stage.
     */
    public const PROBE_MARKER = 'kumaro-shield-specific-probe';

    public function inspect(): HardeningAssessment
    {
        try {
            $effective = $this->effective_output();
        } catch (\Throwable $e) {
            if ($this->is_unsupported($e)) {
                return $this->assess_unsupported(
                    self::CURRENT_UNKNOWN,
                    'Login error disclosure inspection does not apply here.'
                );
            }

            return $this->assess_indeterminate(
                self::CURRENT_UNKNOWN,
                'The current login error disclosure state could not be determined.'
            );
        }

        if ($effective === \Kumaro\Shield\Security\Hardening\Execution\LoginErrorDisclosureHardeningAdapter::GENERIC_MESSAGE) {
            return $this->assess_compliant(
                self::CURRENT_GENERIC,
                'Login failures show a generic error message.'
            );
        }

        if (strpos($effective, self::PROBE_MARKER) !== false) {
            return $this->assess_non_compliant(
                self::CURRENT_SPECIFIC,
                'Login failures show specific error messages.'
            );
        }

        return $this->assess_indeterminate(
            self::CURRENT_UNKNOWN,
            'The current login error disclosure state could not be determined.'
        );
    }

    /**
     * Effective rendered output for a failed login: the probe
     * error through the object seam, rendered the way core
     * renders it, then through the rendered seam.
     *
     * @throws HardeningInspectionException When the state cannot be established safely.
     */
    private function effective_output(): string
    {
        if (!class_exists('WP_Error')) {
            throw new HardeningInspectionException(
                'Login error disclosure inspection requires the WordPress error object.'
            );
        }

        try {
            $probe = new \WP_Error();
            $probe->add(self::PROBE_CODE, self::PROBE_MESSAGE);
        } catch (\Throwable $e) {
            throw new HardeningInspectionException(
                'Login error disclosure probe could not be built safely.'
            );
        }

        $object = $this->environment()->filtered_value('wp_login_errors', $probe);
        $rendered = self::render_like_login_header($object);

        $effective = $this->environment()->filtered_value('login_errors', $rendered);

        if (!is_string($effective)) {
            throw new HardeningInspectionException(
                'Login error disclosure output is not a readable message.'
            );
        }

        return $effective;
    }

    /**
     * Render one error value the way core's login header
     * renders failure errors: informational ('message'
     * severity) items are separate from the error output;
     * several failure messages become a list; one becomes a
     * paragraph; none renders nothing. Pure string handling —
     * no hooks fire, nothing is echoed, nothing is stored.
     *
     * @param mixed $error Untrusted object-seam output.
     *
     * @throws HardeningInspectionException When the value has no interpretable error shape.
     */
    public static function render_like_login_header($error): string
    {
        if (!$error instanceof \WP_Error) {
            throw new HardeningInspectionException(
                'Login error disclosure object state is not a WordPress error.'
            );
        }

        try {
            // Core guarantees the error shape below; any
            // runtime deviation throws out to the inspection
            // failure below instead of inventing a verdict.
            $codes = $error->get_error_codes();
            $error_list = [];

            // Core guarantees string codes with string
            // messages; any runtime deviation throws out to the
            // inspection failure below instead of inventing a
            // verdict.
            foreach ($codes as $code) {
                if (!is_string($code) && !is_int($code)) {
                    throw new HardeningInspectionException(
                        'Login error disclosure error code is unreadable.'
                    );
                }

                if ($error->get_error_data($code) === 'message') {
                    continue;
                }

                foreach ($error->get_error_messages($code) as $message) {
                    $error_list[] = $message;
                }
            }
        } catch (HardeningInspectionException $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new HardeningInspectionException(
                'Login error disclosure errors could not be read safely.'
            );
        }

        if (count($error_list) > 1) {
            return '<ul class="login-error-list"><li>' . implode('</li><li>', $error_list) . '</li></ul>';
        }

        if (count($error_list) === 1) {
            return '<p>' . $error_list[0] . '</p>';
        }

        return '';
    }
}
