<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

use Kumaro\Shield\Security\Hardening\Execution\LoginErrorDisclosureHardeningAdapter;

/**
 * Login error disclosure blocked-state notice model (M4.15
 * third automatic control).
 *
 * Read-only evidence that no automatic action is offered for
 * the login_error_disclosure control on multisite
 * installations: wp-login.php behavior is effectively
 * network/global while subsite policy ownership would be
 * ambiguous. Informational only: it offers no execution
 * affordance, carries no values, and exposes no login or
 * user internals.
 */
final class LoginErrorDisclosureBlocked
{
    public const REASON_MULTISITE = 'multisite';

    /**
     * @var string
     */
    private $control_id;

    /**
     * @var string
     */
    private $reason;

    private function __construct(string $control_id, string $reason)
    {
        $this->control_id = $control_id;
        $this->reason     = $reason;
    }

    /**
     * @throws \InvalidArgumentException When the control or reason is not the blocked pair.
     */
    public static function create(string $control_id, string $reason): self
    {
        if ($control_id !== LoginErrorDisclosureHardeningAdapter::CONTROL_ID) {
            throw new \InvalidArgumentException(
                'Login error disclosure blocked notices exist only for the login_error_disclosure control.'
            );
        }

        if ($reason !== self::REASON_MULTISITE) {
            throw new \InvalidArgumentException(
                'Unknown login error disclosure blocked reason.'
            );
        }

        return new self($control_id, $reason);
    }

    public function control_id(): string
    {
        return $this->control_id;
    }

    public function reason(): string
    {
        return $this->reason;
    }

    public function is_multisite(): bool
    {
        return $this->reason === self::REASON_MULTISITE;
    }
}
