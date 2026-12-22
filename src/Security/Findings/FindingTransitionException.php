<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

/**
 * Illegal finding lifecycle transition (M5.9 foundation).
 *
 * Thrown when a caller requests a status change outside the
 * bounded transition rules (e.g. acknowledging a resolved
 * finding, or resolving outside a completed-scan path). Caller
 * bugs in transition requests surface here — never as silent
 * no-ops that could hide review state.
 */
final class FindingTransitionException extends \RuntimeException
{
}
