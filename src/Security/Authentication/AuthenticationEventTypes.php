<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

/**
 * Genuine production authentication event types (M3.1 — the first
 * real detectors' vocabulary).
 *
 * Only security-relevant signals are emitted: every observed failed
 * login (foundational evidence) and threshold crossings (abuse
 * verdicts). Successful logins are deliberately NOT emitted —
 * persisting every ordinary success would be unjustifiable volume.
 */
final class AuthenticationEventTypes
{
    /**
     * One observed failed login. Severity: low (single failures are normal).
     */
    public const LOGIN_FAILED = 'authentication.login_failed';

    /**
     * Repeated failures from one network identity crossed the abuse
     * threshold within the window. Severity: medium (likely automated
     * abuse; never critical at M3.1 — no blocking, no compromise proof).
     */
    public const FAILURE_THRESHOLD = 'authentication.failure_threshold';

    /**
     * A fresh abuse cycle created a temporary source lockout. One
     * event per lockout — never per denied attempt. Severity: medium
     * (enforcement against likely abuse, not compromise evidence).
     */
    public const SOURCE_TEMPORARILY_LOCKED = 'authentication.source_temporarily_locked';

    private function __construct()
    {
    }
}
