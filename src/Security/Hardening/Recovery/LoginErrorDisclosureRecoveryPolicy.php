<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Recovery;

/**
 * Generic login message reconciliation policy (M4.15 third
 * automatic control).
 *
 * The message signal is partial: themes or extensions may
 * replace the standard login output independently, so the
 * observed value can never prove the effective disclosure
 * posture. Automated restoration is not eligible.
 */
final class LoginErrorDisclosureRecoveryPolicy extends BaseHardeningRecoveryPolicy
{
    public const CONTROL_ID = 'login_error_disclosure';
    public const BEFORE_KEY = 'login_error_disclosure_state';

    public function __construct()
    {
        parent::__construct(
            self::CONTROL_ID,
            self::BEFORE_KEY,
            ['specific_login_errors', 'generic_login_errors'],
            ['generic_login_errors'],
            HardeningRecoveryEligibility::not_eligible(),
            true
        );
    }
}
