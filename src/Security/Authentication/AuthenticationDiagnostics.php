<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

/**
 * Deterministic operational diagnostics for the authentication
 * protection status view (M3.4 visibility).
 *
 * Pure evaluation over the raw stored option payload, the effective
 * (already safely defaulted) configuration, and repository
 * availability — no I/O of its own, no guessing. Only reliably
 * determinable conditions are reported:
 *
 * - protection switched off (from effective configuration);
 * - stored settings present-but-invalid, so safe defaults are in
 *   effect (from raw payload validation — fresh installs with no
 *   stored settings are NOT warned);
 * - event history unavailable (from explicit repository absence;
 *   transient query failures surface separately as an activity
 *   notice, not a persistent diagnostic).
 *
 * Deliberately NOT inferred: proxy presence from request headers
 * (an attacker can send X-Forwarded-For), trust recommendations,
 * or attack claims from event absence.
 */
final class AuthenticationDiagnostics
{
    /**
     * @param mixed $stored Raw kumaro_shield_settings payload (untrusted).
     * @return AuthenticationDiagnostic[]
     */
    public static function evaluate(
        $stored,
        AuthenticationProtectionConfiguration $effective,
        bool $runtime_available
    ): array {
        $diagnostics = [];

        if (!$effective->enabled()) {
            $diagnostics[] = AuthenticationDiagnostic::warning(
                AuthenticationDiagnostic::PROTECTION_DISABLED,
                'Authentication protection is disabled. Kumaro Shield is not tracking or enforcing login-abuse protection.'
            );
        }

        if (!$runtime_available) {
            $diagnostics[] = AuthenticationDiagnostic::warning(
                AuthenticationDiagnostic::RUNTIME_UNAVAILABLE,
                'Security event history is unavailable, so recent activity cannot be shown. Protection enforcement is unaffected.'
            );
        }

        if (self::is_present_but_invalid($stored)) {
            $diagnostics[] = AuthenticationDiagnostic::warning(
                AuthenticationDiagnostic::CONFIGURATION_DEFAULTED,
                'Stored protection settings were invalid, so safe defaults are in effect. Review and save the configuration below.'
            );
        }

        return $diagnostics;
    }

    /**
     * Missing/empty storage means "never configured" (fresh install),
     * not corruption — only present-but-invalid payloads warn.
     *
     * @param mixed $stored
     */
    private static function is_present_but_invalid($stored): bool
    {
        if ($stored === null) {
            return false;
        }

        if (is_array($stored) && count($stored) === 0) {
            return false;
        }

        return count(AuthenticationProtectionConfiguration::validate($stored)) > 0;
    }

    private function __construct()
    {
    }
}
