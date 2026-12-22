<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

use Kumaro\Shield\Security\Hardening\Execution\ApplicationPasswordsHardeningAdapter;

/**
 * Application Password blocked-state notice model (M4.12
 * second automatic control).
 *
 * Read-only evidence that no automatic action is offered for
 * the application_passwords control: either the site is a
 * multisite installation (a hard block — credentials are
 * user/network scoped), or existing credential state could
 * not be established safely (UNKNOWN is never treated as
 * zero). Informational only: it offers no execution
 * affordance, carries no values, and exposes no credential
 * or user internals.
 */
final class ApplicationPasswordBlocked
{
    public const REASON_MULTISITE           = 'multisite';
    public const REASON_UNKNOWN_CREDENTIALS = 'unknown_credentials';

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
        if ($control_id !== ApplicationPasswordsHardeningAdapter::CONTROL_ID) {
            throw new \InvalidArgumentException(
                'Application Password blocked notices exist only for the application_passwords control.'
            );
        }

        if ($reason !== self::REASON_MULTISITE && $reason !== self::REASON_UNKNOWN_CREDENTIALS) {
            throw new \InvalidArgumentException(
                'Unknown Application Password blocked reason.'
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
