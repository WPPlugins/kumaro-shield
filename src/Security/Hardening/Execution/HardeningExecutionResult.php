<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

use Kumaro\Shield\Security\Hardening\Journal\HardeningJournalId;
use Kumaro\Shield\Support\Identifier;

/**
 * Typed execution outcome (M4.3 safety).
 *
 * Immutable and bounded: which control, what happened, a short
 * human explanation, the state codes the audit trail needs, and
 * whether the audit record itself was stored. The audit flag
 * keeps "the change happened but logging failed" visibly
 * distinct from a clean result — a successful security change
 * is never rolled back merely because logging failed, and never
 * reported as fully clean either. Journal health is tracked
 * independently in the same spirit: finalization trouble
 * degrades its own flag without falsifying the security-state
 * outcome. No raw exceptions, no secrets, no request data.
 */
final class HardeningExecutionResult
{
    public const MAX_EXPLANATION_LENGTH = 200;
    public const MAX_STATE_CODE_LENGTH  = 120;

    /**
     * @var string
     */
    private $control_id;

    /**
     * @var HardeningExecutionStatus
     */
    private $status;

    /**
     * @var string
     */
    private $explanation;

    /**
     * @var string Bounded code for the pre-mutation state ('none' when nothing was captured).
     */
    private $previous_state_code;

    /**
     * @var string Bounded code for the policy-desired state.
     */
    private $desired_state_code;

    /**
     * @var bool Whether the audit record for a mutation attempt was stored.
     */
    private $audit_recorded;

    /**
     * @var bool Whether journal finalization succeeded (vacuously true when no journal was attempted).
     */
    private $journal_recorded;

    /**
     * @var string|null Journal identity for the attempt, when one was started.
     */
    private $journal_id;

    private function __construct(
        string $control_id,
        HardeningExecutionStatus $status,
        string $explanation,
        string $previous_state_code,
        string $desired_state_code,
        bool $audit_recorded,
        bool $journal_recorded,
        ?string $journal_id
    ) {
        $this->control_id          = $control_id;
        $this->status              = $status;
        $this->explanation         = $explanation;
        $this->previous_state_code = $previous_state_code;
        $this->desired_state_code  = $desired_state_code;
        $this->audit_recorded      = $audit_recorded;
        $this->journal_recorded    = $journal_recorded;
        $this->journal_id          = $journal_id;
    }

    /**
     * @throws \InvalidArgumentException When any field is malformed.
     */
    public static function create(
        string $control_id,
        HardeningExecutionStatus $status,
        string $explanation,
        string $previous_state_code,
        string $desired_state_code,
        bool $audit_recorded = true,
        bool $journal_recorded = true,
        ?string $journal_id = null
    ): self {
        Identifier::assert_valid($control_id, 'execution result control identifier');

        if ($explanation === '' || strlen($explanation) > self::MAX_EXPLANATION_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid execution explanation for "%s". Use 1-%d characters.',
                    $control_id, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    self::MAX_EXPLANATION_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        self::assert_state_code($control_id, $previous_state_code, 'previous');
        self::assert_state_code($control_id, $desired_state_code, 'desired');

        if ($journal_id !== null) {
            HardeningJournalId::assert_valid($journal_id);
        }

        return new self($control_id, $status, $explanation, $previous_state_code, $desired_state_code, $audit_recorded, $journal_recorded, $journal_id);
    }

    public function control_id(): string
    {
        return $this->control_id;
    }

    public function status(): HardeningExecutionStatus
    {
        return $this->status;
    }

    public function explanation(): string
    {
        return $this->explanation;
    }

    public function previous_state_code(): string
    {
        return $this->previous_state_code;
    }

    public function desired_state_code(): string
    {
        return $this->desired_state_code;
    }

    public function is_audit_recorded(): bool
    {
        return $this->audit_recorded;
    }

    public function is_journal_recorded(): bool
    {
        return $this->journal_recorded;
    }

    public function journal_id(): ?string
    {
        return $this->journal_id;
    }

    /**
     * @throws \InvalidArgumentException When a state code is unbounded.
     */
    private static function assert_state_code(string $control_id, string $code, string $label): void
    {
        if ($code === '' || strlen($code) > self::MAX_STATE_CODE_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid execution %s state code for "%s". Use 1-%d characters.',
                    $label, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    $control_id, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    self::MAX_STATE_CODE_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }
    }
}
