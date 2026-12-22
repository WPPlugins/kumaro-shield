<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;
use Kumaro\Shield\Security\Hardening\HardeningStatus;
use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryAnalysis;
use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryClassification;

/**
 * View-only operational attention classification (M4.8 administration).
 *
 * A deterministic presentation aid derived from existing assessment,
 * analysis, and tracking states. It is never persisted, creates no
 * security decisions, modifies no underlying classification, and is
 * not a threat score: it only orders the "needs attention" section
 * and labels rows so administrators see what requires action,
 * review, or nothing.
 */
final class HardeningAttention
{
    public const ACTION_REQUIRED = 'action_required';
    public const REVIEW_REQUIRED = 'review_required';
    public const INFORMATIONAL   = 'informational';

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::ACTION_REQUIRED,
            self::REVIEW_REQUIRED,
            self::INFORMATIONAL,
        ];
    }

    public static function is_valid(string $level): bool
    {
        return in_array($level, self::all(), true);
    }

    /**
     * Human label for a level. Never used for color-only status.
     *
     * @throws \InvalidArgumentException When the level is unknown.
     */
    public static function label(string $level): string
    {
        switch ($level) {
            case self::ACTION_REQUIRED:
                return 'Needs action';
            case self::REVIEW_REQUIRED:
                return 'Needs review';
            case self::INFORMATIONAL:
                return 'Informational';
            default:
                throw new \InvalidArgumentException(
                    sprintf('Unknown hardening attention level "%s".', $level) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
        }
    }

    /**
     * Deterministic ordering rank: action first, review next,
     * informational last.
     *
     * @throws \InvalidArgumentException When the level is unknown.
     */
    public static function rank(string $level): int
    {
        switch ($level) {
            case self::ACTION_REQUIRED:
                return 0;
            case self::REVIEW_REQUIRED:
                return 1;
            case self::INFORMATIONAL:
                return 2;
            default:
                throw new \InvalidArgumentException(
                    sprintf('Unknown hardening attention level "%s".', $level) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
        }
    }

    /**
     * Attention for one assessed control. An active manual
     * remediation case keeps its control actionable; a
     * non-compliant control always needs action regardless of
     * severity; indeterminate state needs review; anything
     * else (compliant, unsupported) is informational.
     */
    public static function for_control(HardeningAssessment $assessment, bool $has_active_case): string
    {
        if ($has_active_case) {
            return self::ACTION_REQUIRED;
        }

        $status = $assessment->status()->value();

        if ($status === HardeningStatus::NON_COMPLIANT) {
            return self::ACTION_REQUIRED;
        }

        if ($status === HardeningStatus::INDETERMINATE) {
            return self::REVIEW_REQUIRED;
        }

        return self::INFORMATIONAL;
    }

    /**
     * Attention for one incomplete attempt row. An active manual
     * case keeps the attempt actionable; a missing analysis (a
     * degraded row) needs review rather than silently passing;
     * diverged or unsafe evidence needs review; unreviewed
     * readable evidence needs review; a recorded decision
     * without an active case is informational.
     *
     * @param HardeningRecoveryAnalysis|null $analysis Null when recovery analysis degraded for this row.
     */
    public static function for_attempt(
        ?HardeningRecoveryAnalysis $analysis,
        bool $has_resolution,
        bool $has_active_case
    ): string {
        if ($has_active_case) {
            return self::ACTION_REQUIRED;
        }

        if ($analysis === null) {
            return self::REVIEW_REQUIRED;
        }

        $classification = $analysis->classification()->value();

        if ($classification === HardeningRecoveryClassification::STATE_DIVERGED
            || $classification === HardeningRecoveryClassification::UNSAFE_TO_RECOVER
            || $classification === HardeningRecoveryClassification::INDETERMINATE
        ) {
            return self::REVIEW_REQUIRED;
        }

        if ($has_resolution) {
            return self::INFORMATIONAL;
        }

        return self::REVIEW_REQUIRED;
    }
}
