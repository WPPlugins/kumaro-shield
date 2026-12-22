<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Immutable bounded authorization set (M6.10).
 *
 * The only container allowed to hold enforcement
 * authority: at most one package, duplicates rejected,
 * deterministic by construction. M6.10 operates with
 * zero or one entries — an empty set authorizes nothing,
 * which is the production state. Conflicting entries
 * (same rule ID and revision twice) are refused loudly at
 * composition time, never resolved silently at request
 * time.
 */
final class WafEnforcementAuthorizationSet
{
    /**
     * Maximum packages held. One candidate, one package:
     * broadening enforcement scope needs architecture
     * review, not a quiet second entry.
     */
    public const MAX_AUTHORIZATIONS = 1;

    /**
     * @var array<int,WafEnforcementAuthorization> Deterministic order.
     */
    private $entries;

    /**
     * @param array<int,WafEnforcementAuthorization> $entries
     */
    private function __construct(array $entries)
    {
        $this->entries = $entries;
    }

    public static function empty(): self
    {
        return new self([]);
    }

    public static function single(WafEnforcementAuthorization $authorization): self
    {
        return new self([$authorization]);
    }

    /**
     * @param array<array-key,mixed> $entries Candidate entries.
     *
     * @throws \InvalidArgumentException On mistyped, duplicate,
     *     conflicting, or over-cap entries.
     */
    public static function from_list(array $entries): self
    {
        $clean = [];
        $seen  = [];

        foreach (array_values($entries) as $entry) {
            if (!($entry instanceof WafEnforcementAuthorization)) {
                throw new \InvalidArgumentException('Authorization entries must be WafEnforcementAuthorization objects.');
            }

            $key = $entry->authority_key();

            if (isset($seen[$key])) {
                throw new \InvalidArgumentException(
                    'Conflicting duplicate authorization for "' . $key . '".' // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }

            $seen[$key] = true;
            $clean[]    = $entry;
        }

        if (count($clean) > self::MAX_AUTHORIZATIONS) {
            throw new \InvalidArgumentException('Authorization set exceeds its bound.');
        }

        usort(
            $clean,
            static function (WafEnforcementAuthorization $a, WafEnforcementAuthorization $b): int {
                return strcmp($a->authority_key(), $b->authority_key());
            }
        );

        return new self($clean);
    }

    public function count(): int
    {
        return count($this->entries);
    }

    /**
     * @return array<int,WafEnforcementAuthorization>
     */
    public function all(): array
    {
        return $this->entries;
    }

    public function find(string $rule_id, int $revision): ?WafEnforcementAuthorization
    {
        foreach ($this->entries as $entry) {
            if ($entry->rule_id() === $rule_id && $entry->revision() === $revision) {
                return $entry;
            }
        }

        return null;
    }
}
