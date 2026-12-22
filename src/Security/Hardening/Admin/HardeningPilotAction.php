<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

use Kumaro\Shield\Security\Hardening\HardeningCatalog;
use Kumaro\Shield\Security\Hardening\Execution\HardeningExecutionFingerprint;
use Kumaro\Shield\Support\Identifier;

/**
 * Pilot execution affordance (M4.9 pilot).
 *
 * Immutable read model for the single explicit administrator
 * action: which pilot control is non-compliant and
 * automatically remediable, its operational metadata, and the
 * stale-state fingerprint the confirmation must return. It
 * carries no values, no callbacks, and no authority — only the
 * bounded provenance the server re-verifies at submission.
 */
final class HardeningPilotAction
{
    /**
     * @var string
     */
    private $control_id;

    /**
     * @var string Explicit impact wording from the fresh plan.
     */
    private $impact;

    /**
     * @var string Explicit reversibility wording from the fresh plan.
     */
    private $reversibility;

    /**
     * @var string Opaque stale-state fingerprint for the fresh pair.
     */
    private $fingerprint;

    private function __construct(string $control_id, string $impact, string $reversibility, string $fingerprint)
    {
        $this->control_id    = $control_id;
        $this->impact        = $impact;
        $this->reversibility = $reversibility;
        $this->fingerprint   = $fingerprint;
    }

    /**
     * @throws \InvalidArgumentException When any field is malformed or the control is not the pilot.
     */
    public static function create(
        string $control_id,
        string $impact,
        string $reversibility,
        string $fingerprint
    ): self {
        if ($control_id !== HardeningCatalog::CONTROL_XMLRPC) {
            throw new \InvalidArgumentException(
                'Pilot execution affordances exist only for the pilot control.'
            );
        }

        Identifier::assert_valid($impact, 'pilot action impact');
        Identifier::assert_valid($reversibility, 'pilot action reversibility');

        if (strlen($fingerprint) !== HardeningExecutionFingerprint::LENGTH
            || preg_match('/^[0-9a-f]{64}$/', $fingerprint) !== 1
        ) {
            throw new \InvalidArgumentException(
                'Pilot execution requires a well-formed stale-state fingerprint.'
            );
        }

        return new self($control_id, $impact, $reversibility, $fingerprint);
    }

    public function control_id(): string
    {
        return $this->control_id;
    }

    public function impact(): string
    {
        return $this->impact;
    }

    public function reversibility(): string
    {
        return $this->reversibility;
    }

    public function fingerprint(): string
    {
        return $this->fingerprint;
    }
}
