<?php

declare(strict_types=1);

namespace Kumaro\Shield\Compatibility;

use Kumaro\Shield\Environment\Environment;

/**
 * Compatibility requirement contract (M1.3 foundation).
 *
 * A requirement evaluates itself against the read-only Environment
 * and returns a structured result. Deliberately not a generic rule
 * framework: one requirement checks one foundation concern.
 */
interface CompatibilityRequirement
{
    /**
     * Stable deterministic identifier (lowercase letters, digits,
     * underscores). Never a class name, never user-supplied.
     */
    public function id(): string;

    /**
     * Evaluate against the environment. Must be side-effect free:
     * no I/O, no writes, no network — reads only.
     */
    public function check(Environment $environment): CompatibilityResult;
}
