<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

use Kumaro\Shield\Security\Hardening\Credentials\ApplicationPasswordCredentialState;
use Kumaro\Shield\Security\Hardening\Execution\ApplicationPasswordExecutionFingerprint;
use Kumaro\Shield\Security\Hardening\Execution\ApplicationPasswordsHardeningAdapter;
use Kumaro\Shield\Support\Identifier;

/**
 * Application Password execution affordance (M4.12 second
 * automatic control).
 *
 * Immutable read model for the explicit administrator action:
 * which control is non-compliant and automatically remediable,
 * its operational metadata, the stale-state fingerprint the
 * confirmation must return, and the credential eligibility
 * class the administrator reviewed. It carries no values, no
 * callbacks, no credential material, and no authority — only
 * the bounded provenance the server re-verifies at submission.
 */
final class ApplicationPasswordAction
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
     * @var string Opaque credential-aware fingerprint for the fresh review.
     */
    private $fingerprint;

    /**
     * @var string Reviewed credential classification.
     */
    private $credential_classification;

    /**
     * @var int Known credential total; zero unless presence is known.
     */
    private $credential_count;

    /**
     * @var int Known user total; zero unless presence is known.
     */
    private $user_count;

    /**
     * @var bool Whether exact counts may be shown.
     */
    private $counts_displayable;

    private function __construct(
        string $control_id,
        string $impact,
        string $reversibility,
        string $fingerprint,
        string $credential_classification,
        int $credential_count,
        int $user_count,
        bool $counts_displayable
    ) {
        $this->control_id              = $control_id;
        $this->impact                  = $impact;
        $this->reversibility           = $reversibility;
        $this->fingerprint             = $fingerprint;
        $this->credential_classification = $credential_classification;
        $this->credential_count        = $credential_count;
        $this->user_count              = $user_count;
        $this->counts_displayable      = $counts_displayable;
    }

    /**
     * @throws \InvalidArgumentException When any field is malformed or the control is not application_passwords.
     */
    public static function create(
        string $control_id,
        string $impact,
        string $reversibility,
        string $fingerprint,
        string $credential_classification,
        int $credential_count,
        int $user_count,
        bool $counts_displayable
    ): self {
        if ($control_id !== ApplicationPasswordsHardeningAdapter::CONTROL_ID) {
            throw new \InvalidArgumentException(
                'Application Password execution affordances exist only for the application_passwords control.'
            );
        }

        Identifier::assert_valid($impact, 'application password action impact');
        Identifier::assert_valid($reversibility, 'application password action reversibility');

        if (strlen($fingerprint) !== ApplicationPasswordExecutionFingerprint::LENGTH
            || preg_match('/^[0-9a-f]{64}$/', $fingerprint) !== 1
        ) {
            throw new \InvalidArgumentException(
                'Application Password execution requires a well-formed stale-state fingerprint.'
            );
        }

        if ($credential_classification !== ApplicationPasswordCredentialState::ZERO_KNOWN
            && $credential_classification !== ApplicationPasswordCredentialState::ONE_OR_MORE
        ) {
            throw new \InvalidArgumentException(
                'Application Password execution requires a known credential classification.'
            );
        }

        if ($credential_count < 0 || $user_count < 0) {
            throw new \InvalidArgumentException(
                'Application Password credential counts must be non-negative.'
            );
        }

        if ($credential_classification === ApplicationPasswordCredentialState::ZERO_KNOWN
            && ($credential_count !== 0 || $user_count !== 0 || $counts_displayable)
        ) {
            throw new \InvalidArgumentException(
                'A reviewed zero-credential state carries no counts.'
            );
        }

        return new self(
            $control_id,
            $impact,
            $reversibility,
            $fingerprint,
            $credential_classification,
            $credential_count,
            $user_count,
            $counts_displayable
        );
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

    public function credential_classification(): string
    {
        return $this->credential_classification;
    }

    public function credential_count(): int
    {
        return $this->credential_count;
    }

    public function user_count(): int
    {
        return $this->user_count;
    }

    public function counts_displayable(): bool
    {
        return $this->counts_displayable;
    }

    /**
     * Whether the form must demand the stronger explicit
     * confirmation: known credentials may stop authenticating.
     */
    public function requires_strong_confirmation(): bool
    {
        return $this->credential_classification === ApplicationPasswordCredentialState::ONE_OR_MORE;
    }
}
