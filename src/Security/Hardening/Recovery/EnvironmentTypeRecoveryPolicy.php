<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Recovery;

/**
 * Environment-type reconciliation policy (M4.5 reasoning).
 *
 * Environment identity has no reliable inverse: staging or
 * development types may be intentional, and changing identity
 * automatically could break workflows. Not eligible.
 */
final class EnvironmentTypeRecoveryPolicy extends BaseHardeningRecoveryPolicy
{
    public const CONTROL_ID = 'environment_type';
    public const BEFORE_KEY = 'environment_state';

    public function __construct()
    {
        parent::__construct(
            self::CONTROL_ID,
            self::BEFORE_KEY,
            ['environment_production', 'environment_non_production'],
            ['environment_production'],
            HardeningRecoveryEligibility::not_eligible(),
            true
        );
    }
}
