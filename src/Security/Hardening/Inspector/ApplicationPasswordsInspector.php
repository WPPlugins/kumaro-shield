<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Inspector;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;

/**
 * Application Password authentication inspector (M4.12 second
 * automatic control).
 *
 * Desired posture is unavailable Application Password
 * authentication. Detection reads the effective WordPress state
 * only — the same semantic seam core itself consults
 * (wp_is_application_passwords_available) — and states that
 * partial scope honestly: only Application Password credential
 * acceptance for REST and XML-RPC authentication is governed
 * here. Normal WordPress password login is unaffected, existing
 * credentials are preserved, and nothing here disables anything.
 */
final class ApplicationPasswordsInspector extends BaseHardeningInspector
{
    public const CURRENT_AVAILABLE   = 'application_passwords_available';
    public const CURRENT_UNAVAILABLE = 'application_passwords_unavailable';
    public const CURRENT_UNKNOWN     = 'unknown';

    public function inspect(): HardeningAssessment
    {
        try {
            $available = (bool) $this->environment()->filtered_value('wp_is_application_passwords_available', true);

            if (!$available) {
                return $this->assess_compliant(
                    self::CURRENT_UNAVAILABLE,
                    'Application Password authentication is unavailable.'
                );
            }

            return $this->assess_non_compliant(
                self::CURRENT_AVAILABLE,
                'Application Password authentication is available.'
            );
        } catch (\Throwable $e) {
            if ($this->is_unsupported($e)) {
                return $this->assess_unsupported(
                    self::CURRENT_UNKNOWN,
                    'Application Password authentication inspection does not apply here.'
                );
            }

            return $this->assess_indeterminate(
                self::CURRENT_UNKNOWN,
                'The current Application Password authentication state could not be determined.'
            );
        }
    }
}
