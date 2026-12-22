<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

use Kumaro\Shield\Security\Hardening\Execution\LoginErrorDisclosureExecutionFingerprint;
use Kumaro\Shield\Security\Hardening\Execution\LoginErrorDisclosureHardeningAdapter;
use Kumaro\Shield\Support\Identifier;

/**
 * Login error disclosure execution affordance (M4.15 third
 * automatic control).
 *
 * Immutable read model for the explicit administrator action:
 * which control is non-compliant and automatically remediable,
 * its operational metadata, and the stale-state fingerprint
 * the confirmation must return. It carries no values, no
 * callbacks, no login data, and no authority — only the
 * bounded provenance the server re-verifies at submission.
 */
final class LoginErrorDisclosureAction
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
     * @var string Opaque stale-state fingerprint for the fresh review.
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
     * @throws \InvalidArgumentException When any field is malformed or the control is not login_error_disclosure.
     */
    public static function create(
        string $control_id,
        string $impact,
        string $reversibility,
        string $fingerprint
    ): self {
        if ($control_id !== LoginErrorDisclosureHardeningAdapter::CONTROL_ID) {
            throw new \InvalidArgumentException(
                'Login error disclosure execution affordances exist only for the login_error_disclosure control.'
            );
        }

        Identifier::assert_valid($impact, 'login error disclosure action impact');
        Identifier::assert_valid($reversibility, 'login error disclosure action reversibility');

        if (strlen($fingerprint) !== LoginErrorDisclosureExecutionFingerprint::LENGTH
            || preg_match('/^[0-9a-f]{64}$/', $fingerprint) !== 1
        ) {
            throw new \InvalidArgumentException(
                'Login error disclosure execution requires a well-formed stale-state fingerprint.'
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
