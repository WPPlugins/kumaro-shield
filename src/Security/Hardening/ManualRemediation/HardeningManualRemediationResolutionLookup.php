<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\ManualRemediation;

use Kumaro\Shield\Security\Hardening\Review\HardeningRecoveryResolution;

/**
 * Read-only M4.6 resolution source for case opening (M4.7 tracking).
 *
 * The manual-remediation service must resolve the
 * authoritative governance decision server-side from the
 * submitted resolution identity — never trust browser
 * fields for disposition, journal, or control context. This
 * narrow seam provides exactly that read without giving
 * M4.7 any way to alter M4.6 decisions (there is no write
 * here) and without M4.6 depending back on M4.7.
 */
interface HardeningManualRemediationResolutionLookup
{
    /**
     * The resolution for an opaque resolution identity, or
     * null when no such governance decision exists.
     *
     * @throws \InvalidArgumentException When the resolution identity is malformed.
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On storage failure or corrupt rows.
     */
    public function find(string $resolution_id): ?HardeningRecoveryResolution;
}
