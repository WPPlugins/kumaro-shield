<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

/**
 * Finding source-type vocabulary (M5.9 foundation).
 *
 * A finding is durable reviewable evidence produced by exactly ONE
 * scanner evidence source. The source type travels in the finding
 * identity (fingerprint) and in resolution scoping, so one source
 * can never resolve another source's finding and evidence
 * dimensions are never merged into a stronger claim.
 *
 * CROSS_SIGNAL_CORRELATION = DEFERRED: no finding combines
 * multiple source types; a future correlation layer may read
 * findings, never rewrite them into verdicts.
 */
final class FindingSourceType
{
    public const CORE_INTEGRITY      = 'core_integrity';
    public const COMPONENT_INTEGRITY = 'component_integrity';
    public const PLACEMENT           = 'placement';
    public const SIGNATURE           = 'signature';
    public const HEURISTIC           = 'heuristic';

    /**
     * @throws \InvalidArgumentException On unknown source types.
     */
    public static function assert_valid(string $source_type): void
    {
        if ($source_type !== self::CORE_INTEGRITY
            && $source_type !== self::COMPONENT_INTEGRITY
            && $source_type !== self::PLACEMENT
            && $source_type !== self::SIGNATURE
            && $source_type !== self::HEURISTIC) {
            throw new \InvalidArgumentException('Invalid finding source type.');
        }
    }

    private function __construct()
    {
    }
}
