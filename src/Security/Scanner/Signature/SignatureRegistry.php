<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Signature;

/**
 * Immutable bounded signature registry (M5.7 foundation).
 *
 * A closed, auditable pattern set: unique IDs (hence unique
 * ID+revision in v1), at most 256 definitions, deterministic
 * evaluation order (sorted by ID at construction — matching
 * results never depend on insertion order), and no callbacks of
 * any kind (definitions are data; the matcher interprets exactly
 * one match type). v1 admits builtin provenance only, so remote
 * feeds and custom patterns are rejected at the gate rather than
 * stored as aspirations.
 */
final class SignatureRegistry
{
    public const MAX_SIGNATURES = 256;

    /**
     * @var SignatureDefinition[]
     */
    private $signatures;

    /**
     * @param SignatureDefinition[] $signatures
     */
    private function __construct(array $signatures)
    {
        $this->signatures = $signatures;
    }

    /**
     * @param array<array-key,mixed> $signatures
     *
     * @throws \InvalidArgumentException On registry violations.
     */
    public static function create(array $signatures): self
    {
        if ($signatures === [] || count($signatures) > self::MAX_SIGNATURES) {
            throw new \InvalidArgumentException('Registry must carry 1-256 signatures.');
        }

        $clean = [];
        $seen  = [];

        foreach (array_values($signatures) as $signature) {
            if (!$signature instanceof SignatureDefinition) {
                throw new \InvalidArgumentException('Registry carries signature definitions.');
            }

            if (isset($seen[$signature->id()])) {
                throw new \InvalidArgumentException('Signature IDs must be unique.');
            }

            $seen[$signature->id()] = true;
            $clean[]                = $signature;
        }

        usort($clean, function (SignatureDefinition $first, SignatureDefinition $second): int {
            return strcmp($first->id(), $second->id());
        });

        return new self($clean);
    }

    /**
     * @return SignatureDefinition[] Deterministic ID order.
     */
    public function signatures(): array
    {
        return $this->signatures;
    }

    public function count(): int
    {
        return count($this->signatures);
    }

    /**
     * Longest alternate across the registry: the single overlap
     * budget every stream matcher shares.
     */
    public function max_pattern_length(): int
    {
        $max = 0;

        foreach ($this->signatures as $signature) {
            $length = $signature->max_pattern_length();

            if ($length > $max) {
                $max = $length;
            }
        }

        return $max;
    }
}
