<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Immutable deterministic builtin rule registry (M6.3 foundation).
 *
 * An ordered list of (rule, matcher) entries: unique rule IDs,
 * at most MAX_BUILTIN_RULES entries, stable insertion order, no
 * dynamic filesystem loading, no network loading. Construction
 * validates everything up front and fails safe (throws) on
 * duplicates, oversize, or mistyped entries — a malformed
 * registry can never reach the evaluator, so evaluation
 * incompleteness from registry shape is impossible by
 * construction and rule failure (§39) means only a throwing
 * matcher at runtime.
 */
final class WafRuleRegistry
{
    /**
     * Explicit ruleset version for diagnostics: exactly what
     * inspected a request is always statable. Bumped to 6.9.1
     * for the M6.9A traversal revision-2 content change; any
     * further material registry change bumps it again.
     */
    public const RULESET_VERSION = '6.9.1';

    /**
     * @var array<int,array{rule:WafRule,matcher:RuleMatcher}>
     */
    private $entries;

    /**
     * @param array<int,array{rule:WafRule,matcher:RuleMatcher}> $entries
     */
    private function __construct(array $entries)
    {
        $this->entries = $entries;
    }

    /**
     * @param array<array-key,mixed> $entries Candidate entries.
     *
     * @throws \InvalidArgumentException On mistyped entries,
     *     duplicate rule IDs, or oversize registries.
     */
    public static function from_entries(array $entries): self
    {
        $clean = [];
        $seen  = [];

        foreach (array_values($entries) as $entry) {
            if (!is_array($entry)
                || !isset($entry['rule'], $entry['matcher'])
                || !($entry['rule'] instanceof WafRule)
                || !($entry['matcher'] instanceof RuleMatcher)) {
                throw new \InvalidArgumentException('Registry entries must pair a WafRule with a RuleMatcher.');
            }

            $id = $entry['rule']->rule_id();

            if (isset($seen[$id])) {
                throw new \InvalidArgumentException('Registry rule IDs must be unique.');
            }

            $seen[$id] = true;

            $clean[] = ['rule' => $entry['rule'], 'matcher' => $entry['matcher']];
        }

        if (count($clean) > FirewallBounds::MAX_BUILTIN_RULES) {
            throw new \InvalidArgumentException('Registry exceeds the builtin rule ceiling.');
        }

        return new self($clean);
    }

    public static function empty(): self
    {
        return new self([]);
    }

    public function count(): int
    {
        return count($this->entries);
    }

    /**
     * @return array<int,array{rule:WafRule,matcher:RuleMatcher}>
     */
    public function entries(): array
    {
        return $this->entries;
    }

    /**
     * @return array<int,string> Stable rule-ID order.
     */
    public function rule_ids(): array
    {
        $ids = [];

        foreach ($this->entries as $entry) {
            $ids[] = $entry['rule']->rule_id();
        }

        return $ids;
    }

    public function get(string $rule_id): ?WafRule
    {
        foreach ($this->entries as $entry) {
            if ($entry['rule']->rule_id() === $rule_id) {
                return $entry['rule'];
            }
        }

        return null;
    }
}
