<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Recovery;

use Kumaro\Shield\Security\Hardening\Journal\HardeningJournalId;
use Kumaro\Shield\Support\Identifier;

/**
 * Immutable recovery-analysis result (M4.5 reasoning foundation).
 *
 * A read-only verdict over one STARTED journal entry: what the
 * fresh live inspection found, how it compares to the captured
 * before-state and the desired state, which conservative
 * classification follows, whether any future recovery could
 * even be considered, and which bounded explanation code led
 * here. Evidence only — resolving, resuming, or restoring
 * anything is unrepresentable through this object.
 */
final class HardeningRecoveryAnalysis
{
    public const MAX_STATE_CODE_LENGTH = 120;

    /**
     * @var string
     */
    private $journal_id;

    /**
     * @var string
     */
    private $control_id;

    /**
     * @var HardeningRecoveryClassification
     */
    private $classification;

    /**
     * @var string
     */
    private $current_state_code;

    /**
     * @var string
     */
    private $desired_state_code;

    /**
     * @var bool
     */
    private $before_state_match;

    /**
     * @var bool
     */
    private $desired_state_match;

    /**
     * @var HardeningRecoveryEligibility
     */
    private $eligibility;

    /**
     * @var HardeningRecoveryExplanation
     */
    private $explanation;

    /**
     * @var \DateTimeImmutable UTC analysis instant.
     */
    private $analyzed_at;

    private function __construct(
        string $journal_id,
        string $control_id,
        HardeningRecoveryClassification $classification,
        string $current_state_code,
        string $desired_state_code,
        bool $before_state_match,
        bool $desired_state_match,
        HardeningRecoveryEligibility $eligibility,
        HardeningRecoveryExplanation $explanation,
        \DateTimeImmutable $analyzed_at
    ) {
        $this->journal_id          = $journal_id;
        $this->control_id          = $control_id;
        $this->classification      = $classification;
        $this->current_state_code  = $current_state_code;
        $this->desired_state_code  = $desired_state_code;
        $this->before_state_match  = $before_state_match;
        $this->desired_state_match = $desired_state_match;
        $this->eligibility         = $eligibility;
        $this->explanation         = $explanation;
        $this->analyzed_at         = $analyzed_at;
    }

    /**
     * @throws \InvalidArgumentException When any field is malformed.
     */
    public static function create(
        string $journal_id,
        string $control_id,
        HardeningRecoveryClassification $classification,
        string $current_state_code,
        string $desired_state_code,
        bool $before_state_match,
        bool $desired_state_match,
        HardeningRecoveryEligibility $eligibility,
        HardeningRecoveryExplanation $explanation,
        \DateTimeImmutable $analyzed_at
    ): self {
        HardeningJournalId::assert_valid($journal_id);
        Identifier::assert_valid($control_id, 'recovery analysis control identifier');
        self::assert_state_code($control_id, $current_state_code, 'current');
        self::assert_state_code($control_id, $desired_state_code, 'desired');

        return new self(
            $journal_id,
            $control_id,
            $classification,
            $current_state_code,
            $desired_state_code,
            $before_state_match,
            $desired_state_match,
            $eligibility,
            $explanation,
            $analyzed_at->setTimezone(new \DateTimeZone('UTC'))
        );
    }

    public function journal_id(): string
    {
        return $this->journal_id;
    }

    public function control_id(): string
    {
        return $this->control_id;
    }

    public function classification(): HardeningRecoveryClassification
    {
        return $this->classification;
    }

    public function current_state_code(): string
    {
        return $this->current_state_code;
    }

    public function desired_state_code(): string
    {
        return $this->desired_state_code;
    }

    public function before_state_match(): bool
    {
        return $this->before_state_match;
    }

    public function desired_state_match(): bool
    {
        return $this->desired_state_match;
    }

    public function eligibility(): HardeningRecoveryEligibility
    {
        return $this->eligibility;
    }

    /**
     * Alias for the recovery-eligible field named in the
     * milestone contract. Same object as eligibility().
     */
    public function recovery_eligibility(): HardeningRecoveryEligibility
    {
        return $this->eligibility;
    }

    public function explanation(): HardeningRecoveryExplanation
    {
        return $this->explanation;
    }

    public function explanation_code(): string
    {
        return $this->explanation->value();
    }

    public function analyzed_at(): \DateTimeImmutable
    {
        return $this->analyzed_at;
    }

    /**
     * Whether any future executable recovery could be
     * considered. In M4.5 this is false for every production
     * control by construction.
     */
    public function is_recovery_eligible(): bool
    {
        return !$this->eligibility->is_not_eligible()
            && $this->eligibility->value() === HardeningRecoveryEligibility::POTENTIALLY_RECOVERABLE;
    }

    /**
     * @throws \InvalidArgumentException When a state code is unbounded.
     */
    private static function assert_state_code(string $control_id, string $code, string $label): void
    {
        if ($code === '' || strlen($code) > self::MAX_STATE_CODE_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid recovery %s state code for "%s". Use 1-%d characters.',
                    $label, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    $control_id, // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    self::MAX_STATE_CODE_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }
    }
}
