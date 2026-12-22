<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Contract version registry (M7.2).
 *
 * Explicit version contracts so future derivation, state,
 * classifier, or policy changes can never silently
 * reinterpret existing records. Wrong-version records must
 * be rejected or quarantined, never merged.
 */
final class AbuseVersions
{
    /**
     * Behavioral state record format version.
     */
    public const STATE_VERSION = 1;

    /**
     * Classification logic version (no classifier exists yet;
     * the contract reserves the lineage from day one).
     */
    public const CLASSIFIER_VERSION = 1;

    /**
     * Abuse policy vocabulary version (no policy engine yet).
     */
    public const POLICY_VERSION = 1;

    private function __construct()
    {
    }
}
