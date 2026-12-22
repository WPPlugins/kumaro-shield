<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Journal;

use Kumaro\Shield\Security\Hardening\Execution\HardeningBeforeState;
use Kumaro\Shield\Support\Identifier;

/**
 * Immutable hardening change-journal entry (M4.4 foundation).
 *
 * Durable recovery provenance for one automatic execution
 * attempt: which control, what was intended, what existed
 * before, what happened, whether verification passed, whether
 * rollback ran, whether the M2 audit was recorded, and when.
 * Construction flows through named factories that make invalid
 * lifecycle combinations impossible: STARTED entries carry no
 * outcome, and only STARTED entries can be finalized — exactly
 * once per outcome, with completed time never before start.
 *
 * An incomplete (STARTED) record distinguishes "began but final
 * outcome unknown" from "no attempt ever occurred". It never
 * authorizes rollback by itself: future recovery must combine
 * this record with current state, desired state, captured
 * before-state, and a control-specific recovery policy.
 */
final class HardeningChangeJournalEntry
{
    public const MAX_DESIRED_STATE_LENGTH = 120;

    /**
     * @var string Opaque journal identity (32 lowercase hex chars).
     */
    private $id;

    /**
     * @var string
     */
    private $control_id;

    /**
     * @var HardeningJournalStatus
     */
    private $status;

    /**
     * @var string Bounded server-side desired-state code.
     */
    private $desired_state_code;

    /**
     * @var HardeningBeforeState Bounded captured state (never rewritten once started).
     */
    private $before_state;

    /**
     * @var HardeningJournalVerification
     */
    private $verification;

    /**
     * @var HardeningJournalRollback
     */
    private $rollback;

    /**
     * @var bool
     */
    private $audit_recorded;

    /**
     * @var \DateTimeImmutable UTC start instant.
     */
    private $started_at;

    /**
     * @var \DateTimeImmutable|null UTC completion instant; null while started.
     */
    private $completed_at;

    private function __construct(
        string $id,
        string $control_id,
        HardeningJournalStatus $status,
        string $desired_state_code,
        HardeningBeforeState $before_state,
        HardeningJournalVerification $verification,
        HardeningJournalRollback $rollback,
        bool $audit_recorded,
        \DateTimeImmutable $started_at,
        ?\DateTimeImmutable $completed_at
    ) {
        $this->id                 = $id;
        $this->control_id         = $control_id;
        $this->status             = $status;
        $this->desired_state_code = $desired_state_code;
        $this->before_state       = $before_state;
        $this->verification       = $verification;
        $this->rollback           = $rollback;
        $this->audit_recorded     = $audit_recorded;
        $this->started_at         = $started_at;
        $this->completed_at       = $completed_at;
    }

    /**
     * Begin one execution attempt. Verification has not run,
     * rollback has not been attempted, completion is unknown.
     *
     * @throws \InvalidArgumentException When identity, control, or desired state is malformed.
     */
    public static function start(
        string $id,
        string $control_id,
        string $desired_state_code,
        HardeningBeforeState $before_state,
        \DateTimeImmutable $started_at
    ): self {
        HardeningJournalId::assert_valid($id);
        Identifier::assert_valid($control_id, 'journal control identifier');
        self::assert_desired_state($control_id, $desired_state_code);

        if ($before_state->control_id() !== $control_id) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Journal before-state control "%s" does not match entry control "%s".',
                    $before_state->control_id(), // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    $control_id // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        return new self(
            $id,
            $control_id,
            HardeningJournalStatus::started(),
            $desired_state_code,
            $before_state,
            HardeningJournalVerification::not_run(),
            HardeningJournalRollback::not_attempted(),
            false,
            self::utc($started_at),
            null
        );
    }

    /**
     * Finalize a started attempt whose mutation verified compliant.
     *
     * @throws \LogicException When this entry is already completed.
     * @throws \InvalidArgumentException When completion precedes start.
     */
    public function finalize_applied(\DateTimeImmutable $completed_at, bool $audit_recorded): self
    {
        return $this->finalize(
            HardeningJournalStatus::applied(),
            HardeningJournalVerification::compliant(),
            HardeningJournalRollback::not_required(),
            $completed_at,
            $audit_recorded
        );
    }

    /**
     * Finalize a started attempt whose mutation failed before
     * changing state. Verification never ran; rollback was never
     * attempted — recorded exactly so, never conflated with a
     * failed restore.
     *
     * @throws \LogicException When this entry is already completed.
     * @throws \InvalidArgumentException When completion precedes start.
     */
    public function finalize_failed(\DateTimeImmutable $completed_at, bool $audit_recorded): self
    {
        return $this->finalize(
            HardeningJournalStatus::failed(),
            HardeningJournalVerification::not_run(),
            HardeningJournalRollback::not_attempted(),
            $completed_at,
            $audit_recorded
        );
    }

    /**
     * Finalize a started attempt whose mutation was reverted
     * after failed verification. Only a non-compliant
     * verification (or an unreadable/unsupported one) can lead
     * here — a compliant verification is never rolled back.
     *
     * @throws \LogicException When this entry is already completed.
     * @throws \InvalidArgumentException When completion precedes start or verification is compliant.
     */
    public function finalize_rolled_back(
        HardeningJournalVerification $verification,
        \DateTimeImmutable $completed_at,
        bool $audit_recorded
    ): self {
        self::assert_rollback_verification($verification);

        return $this->finalize(
            HardeningJournalStatus::rolled_back(),
            $verification,
            HardeningJournalRollback::succeeded(),
            $completed_at,
            $audit_recorded
        );
    }

    /**
     * Finalize a started attempt whose restore failed after
     * failed verification.
     *
     * @throws \LogicException When this entry is already completed.
     * @throws \InvalidArgumentException When completion precedes start or verification is compliant.
     */
    public function finalize_rollback_failed(
        HardeningJournalVerification $verification,
        \DateTimeImmutable $completed_at,
        bool $audit_recorded
    ): self {
        self::assert_rollback_verification($verification);

        return $this->finalize(
            HardeningJournalStatus::rollback_failed(),
            $verification,
            HardeningJournalRollback::failed(),
            $completed_at,
            $audit_recorded
        );
    }

    public function id(): string
    {
        return $this->id;
    }

    public function control_id(): string
    {
        return $this->control_id;
    }

    public function status(): HardeningJournalStatus
    {
        return $this->status;
    }

    public function desired_state_code(): string
    {
        return $this->desired_state_code;
    }

    public function before_state(): HardeningBeforeState
    {
        return $this->before_state;
    }

    public function verification(): HardeningJournalVerification
    {
        return $this->verification;
    }

    public function rollback(): HardeningJournalRollback
    {
        return $this->rollback;
    }

    public function is_audit_recorded(): bool
    {
        return $this->audit_recorded;
    }

    public function started_at(): \DateTimeImmutable
    {
        return $this->started_at;
    }

    public function completed_at(): ?\DateTimeImmutable
    {
        return $this->completed_at;
    }

    public function is_completed(): bool
    {
        return $this->completed_at !== null;
    }

    /**
     * Material equality across every persisted field, used to
     * recognize identical re-finalization without trusting it
     * blindly anywhere else.
     */
    public function equals(HardeningChangeJournalEntry $other): bool
    {
        if ($this->id !== $other->id
            || $this->control_id !== $other->control_id
            || !$this->status->equals($other->status)
            || $this->desired_state_code !== $other->desired_state_code
            || $this->before_state->values() !== $other->before_state->values()
            || !$this->verification->equals($other->verification)
            || !$this->rollback->equals($other->rollback)
            || $this->audit_recorded !== $other->audit_recorded
        ) {
            return false;
        }

        if ($this->started_at->format('Y-m-d H:i:s') !== $other->started_at->format('Y-m-d H:i:s')) {
            return false;
        }

        if ($this->completed_at === null || $other->completed_at === null) {
            return $this->completed_at === $other->completed_at;
        }

        return $this->completed_at->format('Y-m-d H:i:s') === $other->completed_at->format('Y-m-d H:i:s');
    }

    /**
     * @throws \LogicException When this entry is already completed.
     * @throws \InvalidArgumentException When completion precedes start.
     */
    private function finalize(
        HardeningJournalStatus $status,
        HardeningJournalVerification $verification,
        HardeningJournalRollback $rollback,
        \DateTimeImmutable $completed_at,
        bool $audit_recorded
    ): self {
        if ($this->is_completed()) {
            throw new \LogicException(
                sprintf('Journal entry "%s" is already completed and cannot be rewritten.', $this->id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identity; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        $completed = self::utc($completed_at);

        if ($completed < $this->started_at) {
            throw new \InvalidArgumentException(
                sprintf('Journal entry "%s" completion precedes its start.', $this->id) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identity; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        return new self(
            $this->id,
            $this->control_id,
            $status,
            $this->desired_state_code,
            $this->before_state,
            $verification,
            $rollback,
            $audit_recorded,
            $this->started_at,
            $completed
        );
    }

    /**
     * @throws \InvalidArgumentException When rollback follows a compliant verification.
     */
    private static function assert_rollback_verification(HardeningJournalVerification $verification): void
    {
        if ($verification->value() === HardeningJournalVerification::COMPLIANT
            || $verification->value() === HardeningJournalVerification::NOT_RUN
        ) {
            throw new \InvalidArgumentException(
                'Rollback outcomes require failed verification, never compliant or unrun verification.'
            );
        }
    }

    /**
     * @throws \InvalidArgumentException When the desired-state code is unbounded.
     */
    private static function assert_desired_state(string $control_id, string $desired_state_code): void
    {
        if ($desired_state_code === '' || strlen($desired_state_code) > self::MAX_DESIRED_STATE_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid journal desired state for "%s". Use 1-%d characters.',
                    $control_id, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    self::MAX_DESIRED_STATE_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }
    }

    private static function utc(\DateTimeImmutable $at): \DateTimeImmutable
    {
        return $at->setTimezone(new \DateTimeZone('UTC'));
    }
}
