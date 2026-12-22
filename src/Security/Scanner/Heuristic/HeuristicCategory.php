<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Heuristic;

/**
 * Heuristic category vocabulary (M5.8 foundation).
 *
 * Categories describe the unusual characteristic a heuristic
 * measures — never a finding about intent. Each category is
 * assigned only when the measured bytes actually support it: a
 * large encoded-like run next to a dynamic-execution call is an
 * encoded-execution-context shape, layered decoding calls in one
 * region are a cluster shape, and a very long encoded-like run
 * alone is a long-literal shape. When in doubt the weaker
 * category wins.
 */
final class HeuristicCategory
{
    public const ENCODED_EXECUTION_CONTEXT = 'encoded_execution_context';
    public const OBFUSCATION_CLUSTER       = 'obfuscation_cluster';
    public const LONG_ENCODED_LITERAL      = 'long_encoded_literal';

    /**
     * @throws \InvalidArgumentException On unknown categories.
     */
    public static function assert_valid(string $category): void
    {
        if ($category !== self::ENCODED_EXECUTION_CONTEXT
            && $category !== self::OBFUSCATION_CLUSTER
            && $category !== self::LONG_ENCODED_LITERAL) {
            throw new \InvalidArgumentException('Invalid heuristic category.');
        }
    }
}
