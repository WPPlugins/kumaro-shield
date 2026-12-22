<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

use Kumaro\Shield\Security\Hardening\Execution\ApplicationPasswordsHardeningAdapter;
use Kumaro\Shield\Security\Hardening\Execution\LoginErrorDisclosureHardeningAdapter;
use Kumaro\Shield\Security\Hardening\HardeningCatalog;

/**
 * Pilot policy conflict notice model (M4.10 validation).
 *
 * Read-only evidence that Kumaro Shield's stored pilot policy
 * is enabled while the effective WordPress state does not
 * match it — typically a third-party filter overriding the
 * fixed callback. Informational only: it offers no execution
 * affordance, carries no values, and never identifies a
 * specific conflicting plugin (which is not reliably known).
 */
final class HardeningPilotConflict
{
    /**
     * @var string
     */
    private $control_id;

    private function __construct(string $control_id)
    {
        $this->control_id = $control_id;
    }

    /**
     * @throws \InvalidArgumentException When the control is not an automatically executable control.
     */
    public static function create(string $control_id): self
    {
        if ($control_id !== HardeningCatalog::CONTROL_XMLRPC
            && $control_id !== ApplicationPasswordsHardeningAdapter::CONTROL_ID
            && $control_id !== LoginErrorDisclosureHardeningAdapter::CONTROL_ID
        ) {
            throw new \InvalidArgumentException(
                'Pilot conflict notices exist only for automatically executable controls.'
            );
        }

        return new self($control_id);
    }

    public function control_id(): string
    {
        return $this->control_id;
    }
}
