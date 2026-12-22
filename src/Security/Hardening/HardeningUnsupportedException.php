<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening;

/**
 * Typed unsupported-environment signal (M4.1 detection foundation).
 *
 * Thrown when a control genuinely cannot apply because the required
 * WordPress capability is absent — for example the environment-type
 * concept on installations predating it. Inspectors translate this
 * into an unsupported assessment, never into compliant or
 * indeterminate. It is not a generic error bucket: ordinary read
 * failures use the parent inspection exception instead.
 */
final class HardeningUnsupportedException extends HardeningInspectionException
{
}
