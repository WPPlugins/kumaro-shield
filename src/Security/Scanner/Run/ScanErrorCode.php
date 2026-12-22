<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

/**
 * Bounded scan-run error codes (M5.3 foundation).
 *
 * Operational failures surface as these codes on results — never raw
 * exception dumps, never stack traces, never paths outside the
 * authorized relative alias.
 */
final class ScanErrorCode
{
    public const CURSOR_INVALID   = 'cursor_invalid';
    public const LEASE_BUSY       = 'lease_busy';
    public const LEASE_STALE      = 'lease_stale';
    public const ROOT_INVALID     = 'root_invalid';
    public const ROOT_LOST        = 'root_lost';
    public const ROOT_CHANGED     = 'root_changed';
    public const SCOPE_LOST        = 'scope_lost';
    public const SCOPE_BUSY        = 'scope_busy';
    public const SCOPE_UNAVAILABLE = 'scope_unavailable';
    public const STATE_CONFLICT   = 'state_conflict';
    public const RUN_CANCELLED    = 'run_cancelled';
    public const RUN_NOT_FOUND    = 'run_not_found';
    public const CALLBACK_FAILED  = 'callback_failed';
    public const HARD_LIMIT       = 'hard_limit';
    public const INTERNAL_INVARIANT = 'internal_invariant';
}
