<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Recovery;

/**
 * Core automatic-updates reconciliation policy (M4.5 reasoning).
 *
 * Update governance is ambiguous: opt-out constants, filters,
 * and host policy interact, and no single captured pair can
 * prove the full governance state. Automated restoration is
 * not eligible.
 */
final class CoreAutoUpdatesRecoveryPolicy extends BaseHardeningRecoveryPolicy
{
    public const CONTROL_ID = 'core_auto_updates';
    public const BEFORE_KEY = 'core_auto_updates_state';

    public function __construct()
    {
        parent::__construct(
            self::CONTROL_ID,
            self::BEFORE_KEY,
            ['core_auto_updates_enabled', 'core_auto_updates_disabled'],
            ['core_auto_updates_enabled'],
            HardeningRecoveryEligibility::not_eligible(),
            true
        );
    }
}
