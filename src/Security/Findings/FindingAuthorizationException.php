<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

/**
 * Denied finding review mutation (M5.9 foundation).
 *
 * Thrown when the current actor lacks the management capability
 * for a finding review mutation. Finding IDs alone never
 * authorize action (no IDOR by construction): every review
 * mutation passes through the Authorization seam first.
 */
final class FindingAuthorizationException extends \RuntimeException
{
}
