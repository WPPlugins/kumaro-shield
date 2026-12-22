<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Recovery;

/**
 * Debug-display reconciliation policy (M4.5 reasoning).
 *
 * Configuration-file driven: on-screen debug output is
 * governed by constants that an administrator or host may own
 * outside WordPress, so automated restoration is never safe.
 * Readable states still classify as unsafe; only human review
 * is ever eligible.
 */
final class DebugDisplayRecoveryPolicy extends BaseHardeningRecoveryPolicy
{
    public const CONTROL_ID = 'debug_display';
    public const BEFORE_KEY = 'debug_display_state';

    public function __construct()
    {
        parent::__construct(
            self::CONTROL_ID,
            self::BEFORE_KEY,
            ['debug_display_on', 'debug_display_off'],
            ['debug_display_off'],
            HardeningRecoveryEligibility::manual_review_only(),
            true
        );
    }
}
