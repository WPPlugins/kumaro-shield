<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

/**
 * Finding resolution vocabulary (M5.9 foundation).
 *
 * The only v1 resolution cause: the evidence condition stopped
 * appearing in a later completed scan scope covering that source
 * (`rescan_absent`). Resolution is a system transition recorded
 * with its cause — never an administrator claim, and never set
 * on open or acknowledged findings.
 */
final class FindingResolution
{
    public const RESCAN_ABSENT = 'rescan_absent';

    public const MAX_RESOLUTION_LENGTH = 32;

    /**
     * @throws \InvalidArgumentException On unknown resolutions.
     */
    public static function assert_valid(string $resolution): void
    {
        if ($resolution !== self::RESCAN_ABSENT) {
            throw new \InvalidArgumentException('Invalid finding resolution.');
        }
    }

    private function __construct()
    {
    }
}
