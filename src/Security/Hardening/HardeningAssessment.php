<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening;

/**
 * Typed hardening-assessment result (M4.1 detection foundation).
 *
 * Immutable value object binding one control to its assessment
 * outcome: the status, the observed current state, the desired
 * state from policy, and a short deterministic explanation.
 *
 * Presentation-independent and bounded: states and explanations are
 * short plain-language strings, never raw exceptions, stack traces,
 * secrets, or unbounded data. Inspectors construct these; renderers
 * only escape-display them.
 */
final class HardeningAssessment
{
    public const MAX_STATE_LENGTH       = 120;
    public const MAX_EXPLANATION_LENGTH = 200;

    /**
     * @var HardeningControl
     */
    private $control;

    /**
     * @var HardeningStatus
     */
    private $status;

    /**
     * @var string Bounded machine-readable current state.
     */
    private $current_state;

    /**
     * @var string Bounded machine-readable desired state.
     */
    private $desired_state;

    /**
     * @var string Short deterministic human-readable explanation.
     */
    private $explanation;

    private function __construct(
        HardeningControl $control,
        HardeningStatus $status,
        string $current_state,
        string $desired_state,
        string $explanation
    ) {
        $this->control       = $control;
        $this->status        = $status;
        $this->current_state = $current_state;
        $this->desired_state = $desired_state;
        $this->explanation   = $explanation;
    }

    /**
     * @throws \InvalidArgumentException When a state or the explanation is unbounded.
     */
    public static function create(
        HardeningControl $control,
        HardeningStatus $status,
        string $current_state,
        string $desired_state,
        string $explanation
    ): self {
        if ($current_state === '' || strlen($current_state) > self::MAX_STATE_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid hardening current state for "%s". Use 1-%d characters.',
                    $control->id(), // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    self::MAX_STATE_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        if ($desired_state === '' || strlen($desired_state) > self::MAX_STATE_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid hardening desired state for "%s". Use 1-%d characters.',
                    $control->id(), // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    self::MAX_STATE_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        if ($explanation === '' || strlen($explanation) > self::MAX_EXPLANATION_LENGTH) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Invalid hardening explanation for "%s". Use 1-%d characters.',
                    $control->id(), // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    self::MAX_EXPLANATION_LENGTH // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        return new self($control, $status, $current_state, $desired_state, $explanation);
    }

    public function control(): HardeningControl
    {
        return $this->control;
    }

    public function status(): HardeningStatus
    {
        return $this->status;
    }

    public function current_state(): string
    {
        return $this->current_state;
    }

    public function desired_state(): string
    {
        return $this->desired_state;
    }

    public function explanation(): string
    {
        return $this->explanation;
    }
}
