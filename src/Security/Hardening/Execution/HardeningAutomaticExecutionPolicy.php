<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

use Kumaro\Shield\Security\Hardening\HardeningCatalog;
use Kumaro\Shield\Support\Identifier;

/**
 * Default-deny automatic execution allowlist (M4.3 safety).
 *
 * The compile-time/domain-level boundary between "planned" and
 * "may mutate": only explicitly listed control identifiers may
 * ever resolve to automatic eligibility. Everything else —
 * including READY manual plans — stays manual-only or worse.
 * No dynamic discovery, no action-type execution, no
 * administrator-configured targets, no raw option names.
 *
 * The default policy is empty: with the current five controls,
 * none qualifies for automatic execution (configuration-file
 * edits, transient filter persistence, update-governance
 * guessing, and environment identity changes are all excluded),
 * so production resolves zero automatic controls. A future
 * control joins only through an explicit code change here plus
 * a registered narrow adapter.
 */
final class HardeningAutomaticExecutionPolicy
{
    /**
     * @var array<string,bool> Allowlisted control identifiers.
     */
    private $allowed;

    /**
     * @param array<mixed> $allowed Explicit control identifiers; each one is validated.
     *
     * @throws \InvalidArgumentException When a non-identifier entry is given.
     * @throws \LogicException When an identifier is listed twice.
     */
    public function __construct(array $allowed = [])
    {
        $mapped = [];

        foreach ($allowed as $control_id) {
            if (!is_string($control_id)) {
                throw new \InvalidArgumentException(
                    'Automatic execution allowlist entries must be control identifier strings.'
                );
            }

            Identifier::assert_valid($control_id, 'automatic execution control identifier');

            if (array_key_exists($control_id, $mapped)) {
                throw new \LogicException(
                    sprintf('Automatic execution allowlist lists "%s" twice.', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }

            $mapped[$control_id] = true;
        }

        $this->allowed = $mapped;
    }

    /**
     * The production default: no automatic execution for any
     * control. See the class description for why the list is
     * intentionally empty.
     */
    public static function default(): self
    {
        return new self([]);
    }

    /**
     * The M4.9 pilot production policy, extended by M4.12 to
     * the second automatic control and by M4.15 to the third:
     * exactly the XML-RPC pilot control, the Application
     * Password control, and the login error disclosure
     * control, and nothing else. Production execution wiring
     * uses this — never a broader list — so the three-control
     * boundary is a construction-time fact, not a convention.
     */
    public static function pilot_default(): self
    {
        return new self([HardeningCatalog::CONTROL_XMLRPC, HardeningCatalog::CONTROL_APPLICATION_PASSWORDS, HardeningCatalog::CONTROL_LOGIN_ERROR_DISCLOSURE]);
    }

    public function may_execute(string $control_id): bool
    {
        return array_key_exists($control_id, $this->allowed);
    }

    /**
     * Snapshot of allowlisted identifiers in listing order.
     *
     * @return string[]
     */
    public function allowed(): array
    {
        return array_keys($this->allowed);
    }

    public function count(): int
    {
        return count($this->allowed);
    }
}
