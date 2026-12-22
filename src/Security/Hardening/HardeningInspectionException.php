<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening;

/**
 * Typed inspection failure (M4.1 detection foundation).
 *
 * Thrown inside the read-only environment adapter when the current
 * state cannot be established safely: unavailable WordPress APIs,
 * unreadable constants, or failing filter evaluation. Inspectors
 * translate this into an indeterminate assessment; it never reaches
 * renderers, callers, or stored output.
 */
class HardeningInspectionException extends \RuntimeException
{
}
