<?php

declare(strict_types=1);

namespace Kumaro\Shield\Compatibility;

use Kumaro\Shield\Environment\Environment;

/**
 * Compatibility evaluator (M1.3 foundation).
 *
 * Evaluates an explicitly supplied requirement list against the
 * environment and returns one structured result per requirement,
 * in list order. Stateless: no constructor work, no caching, no
 * I/O of its own — repeated evaluation is deterministic.
 *
 * Failure semantics: an unmet requirement is a normal result
 * (passed() === false), never an exception. Programmer errors —
 * non-requirement entries, malformed identifiers, duplicate
 * identifiers — fail loudly before/without being mistaken for
 * environment incompatibility. Exceptions are never suppressed.
 */
final class CompatibilityEvaluator
{
    /**
     * Identifier shape: lowercase letters, digits, underscores, max 64 chars.
     */
    public const ID_PATTERN = '/^[a-z0-9_]{1,64}$/';

    /**
     * @param CompatibilityRequirement[] $requirements Explicit list, evaluated in order.
     * @return CompatibilityResult[] One result per requirement, in order.
     * @throws \InvalidArgumentException When an entry is not a requirement or an id is malformed.
     * @throws \LogicException When two requirements share an identifier.
     */
    public function evaluate(Environment $environment, array $requirements): array
    {
        $this->assert_valid_list($requirements);

        $results = [];

        foreach ($requirements as $requirement) {
            $results[] = $requirement->check($environment);
        }

        return $results;
    }

    /**
     * @param mixed[] $requirements
     * @throws \InvalidArgumentException
     * @throws \LogicException
     */
    private function assert_valid_list(array $requirements): void
    {
        $seen = [];

        foreach ($requirements as $requirement) {
            if (! ($requirement instanceof CompatibilityRequirement)) {
                throw new \InvalidArgumentException(
                    'Compatibility evaluation requires CompatibilityRequirement instances.'
                );
            }

            $id = $requirement->id();

            if (preg_match(self::ID_PATTERN, $id) !== 1) {
                throw new \InvalidArgumentException(
                    sprintf('Invalid compatibility requirement identifier "%s".', $id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }

            if (isset($seen[$id])) {
                throw new \LogicException(
                    sprintf('Duplicate compatibility requirement identifier "%s".', $id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }

            $seen[$id] = true;
        }
    }
}
