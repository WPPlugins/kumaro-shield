<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Reference;

use Kumaro\Shield\Security\Scanner\Component\ComponentIdentity;

/**
 * Component reference source port (M5.5 foundation).
 *
 * Domain code resolves references through this contract — never
 * HTTP or endpoint strings directly — so orchestration stays
 * testable and reference choices stay behind one narrow seam.
 * Returns a bounded typed result, never raw JSON deeper into the
 * scanner. One fetch addresses exactly one component slug+version;
 * bulk or per-file lookups do not exist at this layer.
 */
interface ComponentReferenceProvider
{
    public function fetch(ComponentIdentity $identity): ComponentReferenceResult;
}
