<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Inspector;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;

/**
 * Current-state inspector boundary for one hardening control
 * (M4.1 detection foundation).
 *
 * Read-only: an inspector observes local WordPress state through
 * the injected environment and returns a typed assessment. It
 * never mutates settings, files, or options, and never throws —
 * unreadable state becomes an indeterminate assessment and
 * inapplicable environments become unsupported.
 */
interface HardeningInspector
{
    /**
     * Identifier of the control this inspector assesses.
     */
    public function control_id(): string;

    /**
     * Assess the control against its policy. Never throws.
     */
    public function inspect(): HardeningAssessment;
}
