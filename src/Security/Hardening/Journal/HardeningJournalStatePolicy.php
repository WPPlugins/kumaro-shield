<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Journal;

use Kumaro\Shield\Security\Hardening\Execution\ApplicationPasswordsHardeningAdapter;
use Kumaro\Shield\Security\Hardening\Execution\AuthenticatedXmlRpcHardeningAdapter;
use Kumaro\Shield\Security\Hardening\Execution\LoginErrorDisclosureHardeningAdapter;
use Kumaro\Shield\Support\Identifier;

/**
 * Before-state durability policy (M4.4 foundation).
 *
 * Explicit safe schema per control: only listed keys for a
 * listed control may reach durable storage. Unknown controls
 * and unknown keys deny by default — future before-state
 * values are never automatically safe to persist. The default
 * policy is empty (deny everything), which is the correct
 * production posture while no automatic control exists;
 * enabling a future control means explicitly listing the
 * bounded keys its recovery analysis needs here.
 */
final class HardeningJournalStatePolicy
{
    /**
     * @var array<string,array<int,string>> Allowed keys per control identifier.
     */
    private $allowed;

    /**
     * @param array<mixed> $allowed Control identifier to allowed key list.
     *
     * @throws \InvalidArgumentException When the map is malformed.
     */
    public function __construct(array $allowed = [])
    {
        $mapped = [];

        foreach ($allowed as $control_id => $keys) {
            if (!is_string($control_id)) {
                throw new \InvalidArgumentException(
                    'Journal state policy controls must be identifier strings.'
                );
            }

            Identifier::assert_valid($control_id, 'journal state policy control');

            if (!is_array($keys)) {
                throw new \InvalidArgumentException(
                    sprintf('Journal state policy keys for "%s" must be a list of strings.', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }

            $listed = [];

            foreach (array_values($keys) as $key) {
                if (!is_string($key)) {
                    throw new \InvalidArgumentException(
                        sprintf('Journal state policy keys for "%s" must be strings.', $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    );
                }

                Identifier::assert_valid($key, 'journal state policy key');

                if (in_array($key, $listed, true)) {
                    throw new \InvalidArgumentException(
                        sprintf('Journal state policy lists "%s" twice for "%s".', $key, $control_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal identifier + rejected-value diagnostics; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    );
                }

                $listed[] = $key;
            }

            $mapped[$control_id] = $listed;
        }

        $this->allowed = $mapped;
    }

    /**
     * Deny-all default: nothing is durable-safe until a control
     * explicitly lists its recovery keys.
     */
    public static function default(): self
    {
        return new self([]);
    }

    /**
     * The M4.9 pilot durability schema, extended by M4.12 to
     * the second automatic control and by M4.15 to the third:
     * exactly the two bounded keys each automatic adapter
     * captures for exact rollback, and nothing else.
     * Production execution journaling uses this so automatic
     * START records persist while every other control and key
     * stays denied.
     */
    public static function pilot_defaults(): self
    {
        return new self([
            AuthenticatedXmlRpcHardeningAdapter::CONTROL_ID => [
                AuthenticatedXmlRpcHardeningAdapter::KEY_OPTION_EXISTS,
                AuthenticatedXmlRpcHardeningAdapter::KEY_OPTION_VALUE,
            ],
            ApplicationPasswordsHardeningAdapter::CONTROL_ID => [
                ApplicationPasswordsHardeningAdapter::KEY_OPTION_EXISTS,
                ApplicationPasswordsHardeningAdapter::KEY_OPTION_VALUE,
            ],
            LoginErrorDisclosureHardeningAdapter::CONTROL_ID => [
                LoginErrorDisclosureHardeningAdapter::KEY_OPTION_EXISTS,
                LoginErrorDisclosureHardeningAdapter::KEY_OPTION_VALUE,
            ],
        ]);
    }

    public function is_allowed(string $control_id, string $key): bool
    {
        return isset($this->allowed[$control_id]) && in_array($key, $this->allowed[$control_id], true);
    }

    /**
     * @return string[]
     */
    public function allowed_keys(string $control_id): array
    {
        return isset($this->allowed[$control_id]) ? $this->allowed[$control_id] : [];
    }

    public function is_known_control(string $control_id): bool
    {
        return array_key_exists($control_id, $this->allowed);
    }
}
