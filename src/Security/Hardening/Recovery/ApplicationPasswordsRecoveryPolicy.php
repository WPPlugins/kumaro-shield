<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Recovery;

/**
 * Application Password reconciliation policy (M4.12 second
 * automatic control).
 *
 * The availability signal is partial: server rules or
 * extensions may govern authentication independently, so the
 * observed value can never prove the effective credential
 * posture. Automated restoration is not eligible.
 */
final class ApplicationPasswordsRecoveryPolicy extends BaseHardeningRecoveryPolicy
{
    public const CONTROL_ID = 'application_passwords';
    public const BEFORE_KEY = 'application_passwords_state';

    public function __construct()
    {
        parent::__construct(
            self::CONTROL_ID,
            self::BEFORE_KEY,
            ['application_passwords_available', 'application_passwords_unavailable'],
            ['application_passwords_disabled'],
            HardeningRecoveryEligibility::not_eligible(),
            true
        );
    }
}
