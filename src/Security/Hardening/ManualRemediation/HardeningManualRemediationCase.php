<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\ManualRemediation;

use Kumaro\Shield\Security\Hardening\Journal\HardeningJournalId;
use Kumaro\Shield\Security\Hardening\Review\HardeningRecoveryResolutionId;
use Kumaro\Shield\Support\Identifier;

/**
 * Manual-remediation tracking case (M4.7 operational foundation).
 *
 * A durable, bounded operational lifecycle for one M4.6
 * manual_remediation_required governance decision: whether
 * outside work has been opened, is pending, is in progress,
 * was freshly verified against live state, or was closed
 * without claiming compliance. Workflow metadata plus a
 * fresh read-only verification — never remediation
 * execution, never a mutation authorization, never a
 * rewrite of the M4.4 journal or the M4.6 resolution.
 *
 * Identity is opaque; the numeric database key (if any) is
 * never the case identity. desired_state_code is bounded
 * provenance captured at opening so later verification can
 * refuse to call an old issue resolved under changed
 * policy semantics. version starts at 1 and increments
 * exactly once per successful transition for optimistic
 * concurrency. No notes, no free text, no raw state.
 */
final class HardeningManualRemediationCase
{
    public const MAX_DESIRED_STATE_CODE_LENGTH = 120;

    /**
     * @var string
     */
    private $case_id;

    /**
     * @var string
     */
    private $resolution_id;

    /**
     * @var string
     */
    private $journal_id;

    /**
     * @var string
     */
    private $control_id;

    /**
     * @var HardeningManualRemediationStatus
     */
    private $status;

    /**
     * @var string Bounded desired-state provenance captured at opening.
     */
    private $desired_state_code;

    /**
     * @var HardeningManualVerificationResult
     */
    private $verification_result;

    /**
     * @var \DateTimeImmutable UTC opening instant.
     */
    private $opened_at;

    /**
     * @var \DateTimeImmutable UTC last-transition instant.
     */
    private $updated_at;

    /**
     * @var \DateTimeImmutable|null UTC verification instant; set only for verified_resolved.
     */
    private $verified_at;

    /**
     * @var int Optimistic-concurrency version, starting at 1.
     */
    private $version;

    private function __construct(
        string $case_id,
        string $resolution_id,
        string $journal_id,
        string $control_id,
        HardeningManualRemediationStatus $status,
        string $desired_state_code,
        HardeningManualVerificationResult $verification_result,
        \DateTimeImmutable $opened_at,
        \DateTimeImmutable $updated_at,
        ?\DateTimeImmutable $verified_at,
        int $version
    ) {
        $this->case_id             = $case_id;
        $this->resolution_id       = $resolution_id;
        $this->journal_id          = $journal_id;
        $this->control_id          = $control_id;
        $this->status              = $status;
        $this->desired_state_code  = $desired_state_code;
        $this->verification_result = $verification_result;
        $this->opened_at           = $opened_at;
        $this->updated_at          = $updated_at;
        $this->verified_at         = $verified_at;
        $this->version             = $version;
    }

    /**
     * Open one tracking case for a manual-remediation
     * governance decision. Always starts at version 1 with
     * status open and no verification recorded.
     *
     * @throws \InvalidArgumentException When any identity, control, or desired code is malformed.
     */
    public static function open(
        string $case_id,
        string $resolution_id,
        string $journal_id,
        string $control_id,
        string $desired_state_code,
        \DateTimeImmutable $now
    ): self {
        self::assert_identities($case_id, $resolution_id, $journal_id, $control_id);
        self::assert_desired_state($control_id, $desired_state_code);

        $at = $now->setTimezone(new \DateTimeZone('UTC'));

        return new self(
            $case_id,
            $resolution_id,
            $journal_id,
            $control_id,
            HardeningManualRemediationStatus::open(),
            $desired_state_code,
            HardeningManualVerificationResult::not_run(),
            $at,
            $at,
            null,
            1
        );
    }

    /**
     * Rebuild a case from durable storage. Stored content is
     * validated with the same invariants as new cases, so a
     * corrupt row can never become a trusted object.
     *
     * @throws \InvalidArgumentException When any field is malformed or the result/status contract breaks.
     */
    public static function reconstitute(
        string $case_id,
        string $resolution_id,
        string $journal_id,
        string $control_id,
        HardeningManualRemediationStatus $status,
        string $desired_state_code,
        HardeningManualVerificationResult $verification_result,
        \DateTimeImmutable $opened_at,
        \DateTimeImmutable $updated_at,
        ?\DateTimeImmutable $verified_at,
        int $version
    ): self {
        self::assert_identities($case_id, $resolution_id, $journal_id, $control_id);
        self::assert_desired_state($control_id, $desired_state_code);
        self::assert_version($version);
        self::assert_verification_contract($status, $verification_result, $verified_at);

        return new self(
            $case_id,
            $resolution_id,
            $journal_id,
            $control_id,
            $status,
            $desired_state_code,
            $verification_result,
            $opened_at->setTimezone(new \DateTimeZone('UTC')),
            $updated_at->setTimezone(new \DateTimeZone('UTC')),
            $verified_at !== null ? $verified_at->setTimezone(new \DateTimeZone('UTC')) : null,
            $version
        );
    }

    /**
     * Derive the next case version for one governance
     * transition. The version increments exactly once; the
     * verification contract is enforced so compliance can
     * never be faked through a status change.
     *
     * @throws \LogicException When this case is already terminal.
     * @throws \InvalidArgumentException When the verification contract breaks.
     */
    public function with_transition(
        HardeningManualRemediationStatus $to,
        HardeningManualVerificationResult $verification_result,
        ?\DateTimeImmutable $verified_at,
        \DateTimeImmutable $now
    ): self {
        if ($this->status->is_terminal()) {
            throw new \LogicException(
                sprintf('Manual remediation case "%s" is terminal and cannot transition.', $this->case_id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identity; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        self::assert_verification_contract($to, $verification_result, $verified_at);

        return new self(
            $this->case_id,
            $this->resolution_id,
            $this->journal_id,
            $this->control_id,
            $to,
            $this->desired_state_code,
            $verification_result,
            $this->opened_at,
            $now->setTimezone(new \DateTimeZone('UTC')),
            $verified_at !== null ? $verified_at->setTimezone(new \DateTimeZone('UTC')) : null,
            $this->version + 1
        );
    }

    public function case_id(): string
    {
        return $this->case_id;
    }

    public function resolution_id(): string
    {
        return $this->resolution_id;
    }

    public function journal_id(): string
    {
        return $this->journal_id;
    }

    public function control_id(): string
    {
        return $this->control_id;
    }

    public function status(): HardeningManualRemediationStatus
    {
        return $this->status;
    }

    public function desired_state_code(): string
    {
        return $this->desired_state_code;
    }

    public function verification_result(): HardeningManualVerificationResult
    {
        return $this->verification_result;
    }

    public function opened_at(): \DateTimeImmutable
    {
        return $this->opened_at;
    }

    public function updated_at(): \DateTimeImmutable
    {
        return $this->updated_at;
    }

    public function verified_at(): ?\DateTimeImmutable
    {
        return $this->verified_at;
    }

    public function version(): int
    {
        return $this->version;
    }

    public function is_terminal(): bool
    {
        return $this->status->is_terminal();
    }

    /**
     * verified_resolved requires a compliant fresh
     * verification with a verification instant; every other
     * status keeps not_run with no instant, so closed or
     * active cases can never carry compliance.
     *
     * @throws \InvalidArgumentException When the contract breaks.
     */
    private static function assert_verification_contract(
        HardeningManualRemediationStatus $status,
        HardeningManualVerificationResult $verification_result,
        ?\DateTimeImmutable $verified_at
    ): void {
        if ($status->value() === HardeningManualRemediationStatus::VERIFIED_RESOLVED) {
            if ($verification_result->value() !== HardeningManualVerificationResult::COMPLIANT) {
                throw new \InvalidArgumentException(
                    'Verified-resolved manual remediation cases require a compliant verification result.'
                );
            }

            if ($verified_at === null) {
                throw new \InvalidArgumentException(
                    'Verified-resolved manual remediation cases require a verification instant.'
                );
            }

            return;
        }

        if ($verification_result->value() !== HardeningManualVerificationResult::NOT_RUN) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Manual remediation status "%s" must keep verification not_run.',
                    $status->value() // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        if ($verified_at !== null) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Manual remediation status "%s" must not carry a verification instant.',
                    $status->value() // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }
    }

    /**
     * @throws \InvalidArgumentException When any identity is malformed.
     */
    private static function assert_identities(
        string $case_id,
        string $resolution_id,
        string $journal_id,
        string $control_id
    ): void {
        HardeningManualRemediationCaseId::assert_valid($case_id);
        HardeningRecoveryResolutionId::assert_valid($resolution_id);
        HardeningJournalId::assert_valid($journal_id);
        Identifier::assert_valid($control_id, 'manual remediation control identifier');
    }

    /**
     * @throws \InvalidArgumentException When the desired-state code is unbounded.
     */
    private static function assert_desired_state(string $control_id, string $desired_state_code): void
    {
        if ($desired_state_code === '' || strlen($desired_state_code) > self::MAX_DESIRED_STATE_CODE_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid manual remediation desired state for "%s". Use 1-%d characters.',
                    $control_id, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    self::MAX_DESIRED_STATE_CODE_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }
    }

    /**
     * @throws \InvalidArgumentException When the version is outside the valid range.
     */
    private static function assert_version(int $version): void
    {
        if ($version < 1) {
            throw new \InvalidArgumentException(
                'Invalid manual remediation case version. Versions start at 1.'
            );
        }
    }
}
