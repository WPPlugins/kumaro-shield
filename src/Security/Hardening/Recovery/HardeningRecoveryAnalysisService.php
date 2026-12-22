<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Recovery;

use Kumaro\Shield\Security\Hardening\HardeningAssessmentService;
use Kumaro\Shield\Security\Hardening\Journal\HardeningChangeJournalEntry;
use Kumaro\Shield\Security\Hardening\Journal\HardeningChangeJournalRepository;

/**
 * Read-only recovery-analysis service (M4.5 reasoning foundation).
 *
 * Turns one incomplete journal entry plus a fresh live
 * inspection into a conservative classification. Evidence only:
 * the journal never authorizes anything, old plans are never
 * resumed, and no repository write, executor call, or adapter
 * call exists on this path by construction.
 *
 * Flow per entry: require STARTED → resolve policy → fresh
 * assessment now → drift check → exact before/desired
 * comparison → classify. Any unreadable or uninterpretable
 * step degrades to INDETERMINATE or UNSAFE with NOT_ELIGIBLE,
 * never to a likely-* verdict.
 */
final class HardeningRecoveryAnalysisService
{
    /**
     * Bulk-analysis ceiling for admin-only listings.
     */
    public const MAX_BULK_LIMIT = 50;

    /**
     * @var HardeningChangeJournalRepository
     */
    private $journal;

    /**
     * @var HardeningAssessmentService
     */
    private $assessments;

    /**
     * @var HardeningRecoveryPolicyRegistry
     */
    private $policies;

    public function __construct(
        HardeningChangeJournalRepository $journal,
        HardeningAssessmentService $assessments,
        HardeningRecoveryPolicyRegistry $policies
    ) {
        $this->journal     = $journal;
        $this->assessments = $assessments;
        $this->policies    = $policies;
    }

    /**
     * Analyze one journal entry without changing anything.
     *
     * @throws \InvalidArgumentException When the entry is not an incomplete STARTED attempt.
     */
    public function analyze(HardeningChangeJournalEntry $entry): HardeningRecoveryAnalysis
    {
        if (!$entry->status()->is_started()) {
            throw new \InvalidArgumentException(
                sprintf(
                    'Recovery analysis accepts only incomplete STARTED entries; journal "%s" is "%s".',
                    $entry->id(), // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    $entry->status()->value() // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                )
            );
        }

        $journal_id     = $entry->id();
        $control_id     = $entry->control_id();
        $journal_desired = $entry->desired_state_code();

        $policy = $this->policies->get($control_id);

        if ($policy === null) {
            return $this->indeterminate(
                $journal_id,
                $control_id,
                'unknown',
                $journal_desired,
                HardeningRecoveryExplanation::recovery_policy_missing()
            );
        }

        $fresh = $this->fresh_assessment($control_id);

        if ($fresh === null) {
            return $this->indeterminate(
                $journal_id,
                $control_id,
                'unknown',
                $journal_desired,
                HardeningRecoveryExplanation::recovery_policy_missing()
            );
        }

        $current       = $fresh->current_state();
        $fresh_desired = $fresh->desired_state();
        $status        = $fresh->status()->value();

        if ($status === 'indeterminate') {
            return $this->indeterminate(
                $journal_id,
                $control_id,
                $current,
                $journal_desired,
                HardeningRecoveryExplanation::fresh_assessment_unavailable()
            );
        }

        if ($status === 'unsupported') {
            if ($policy->is_unsafe()) {
                return $this->unsafe(
                    $journal_id,
                    $control_id,
                    $current,
                    $journal_desired,
                    false,
                    false,
                    $policy,
                    HardeningRecoveryExplanation::fresh_assessment_unsupported()
                );
            }

            return $this->indeterminate(
                $journal_id,
                $control_id,
                $current,
                $journal_desired,
                HardeningRecoveryExplanation::fresh_assessment_unsupported()
            );
        }

        if ($fresh_desired === 'unknown') {
            return $this->indeterminate(
                $journal_id,
                $control_id,
                $current,
                $journal_desired,
                HardeningRecoveryExplanation::desired_state_unknown()
            );
        }

        if ($journal_desired !== $fresh_desired) {
            return HardeningRecoveryAnalysis::create(
                $journal_id,
                $control_id,
                HardeningRecoveryClassification::unsafe_to_recover(),
                $current,
                $journal_desired,
                false,
                false,
                HardeningRecoveryEligibility::not_eligible(),
                HardeningRecoveryExplanation::policy_drift(),
                self::utc_now()
            );
        }

        $desired_match = $this->safe_desired_match($policy, $current, $journal_desired);

        if ($desired_match === null) {
            if ($policy->is_unsafe()) {
                return $this->unsafe(
                    $journal_id,
                    $control_id,
                    $current,
                    $journal_desired,
                    false,
                    false,
                    $policy,
                    HardeningRecoveryExplanation::desired_state_unknown()
                );
            }

            return $this->indeterminate(
                $journal_id,
                $control_id,
                $current,
                $journal_desired,
                HardeningRecoveryExplanation::desired_state_unknown()
            );
        }

        $before_match = $this->safe_before_match($policy, $current, $entry);

        if ($before_match === null) {
            if ($policy->is_unsafe()) {
                return $this->unsafe(
                    $journal_id,
                    $control_id,
                    $current,
                    $journal_desired,
                    false,
                    $desired_match,
                    $policy,
                    HardeningRecoveryExplanation::before_state_not_interpretable()
                );
            }

            return $this->indeterminate(
                $journal_id,
                $control_id,
                $current,
                $journal_desired,
                HardeningRecoveryExplanation::before_state_not_interpretable()
            );
        }

        if ($policy->is_unsafe()) {
            return $this->unsafe(
                $journal_id,
                $control_id,
                $current,
                $journal_desired,
                $before_match,
                $desired_match,
                $policy,
                HardeningRecoveryExplanation::unsafe_control_state()
            );
        }

        if ($desired_match) {
            if ($before_match) {
                if ($status === 'compliant') {
                    return HardeningRecoveryAnalysis::create(
                        $journal_id,
                        $control_id,
                        HardeningRecoveryClassification::no_action_needed(),
                        $current,
                        $journal_desired,
                        true,
                        true,
                        $policy->eligibility(),
                        HardeningRecoveryExplanation::current_matches_both(),
                        self::utc_now()
                    );
                }

                return $this->indeterminate_with_matches(
                    $journal_id,
                    $control_id,
                    $current,
                    $journal_desired,
                    true,
                    true,
                    HardeningRecoveryExplanation::current_matches_both()
                );
            }

            return HardeningRecoveryAnalysis::create(
                $journal_id,
                $control_id,
                HardeningRecoveryClassification::likely_applied(),
                $current,
                $journal_desired,
                false,
                true,
                $policy->eligibility(),
                HardeningRecoveryExplanation::current_matches_desired(),
                self::utc_now()
            );
        }

        if ($before_match) {
            return HardeningRecoveryAnalysis::create(
                $journal_id,
                $control_id,
                HardeningRecoveryClassification::likely_not_applied(),
                $current,
                $journal_desired,
                true,
                false,
                $policy->eligibility(),
                HardeningRecoveryExplanation::current_matches_before(),
                self::utc_now()
            );
        }

        return HardeningRecoveryAnalysis::create(
            $journal_id,
            $control_id,
            HardeningRecoveryClassification::state_diverged(),
            $current,
            $journal_desired,
            false,
            false,
            HardeningRecoveryEligibility::not_eligible(),
            HardeningRecoveryExplanation::current_matches_neither(),
            self::utc_now()
        );
    }

    /**
     * Analyze the newest incomplete entries, bounded and
     * failure-isolated: one unreadable entry degrades to
     * INDETERMINATE without affecting the others. Order follows
     * the journal listing (newest first). Read-only.
     *
     * @return HardeningRecoveryAnalysis[]
     *
     * @throws \InvalidArgumentException When $limit is outside 1..MAX_BULK_LIMIT.
     * @throws \Kumaro\Shield\Security\Event\Persistence\PersistenceException On journal listing failure.
     */
    public function analyze_recent_incomplete(int $limit): array
    {
        if ($limit < 1 || $limit > self::MAX_BULK_LIMIT) {
            throw new \InvalidArgumentException(
                sprintf('Recovery analysis limit must be between 1 and %d.', self::MAX_BULK_LIMIT) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: class-constant/enum token, zero data flow; exception text reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        $entries = $this->journal->find_incomplete($limit);
        $results = [];

        foreach ($entries as $entry) {
            try {
                $results[] = $this->analyze($entry);
            } catch (\Throwable $e) {
                $results[] = $this->fallback_indeterminate($entry);
            }
        }

        return $results;
    }

    /**
     * Fresh live inspection, or null when it cannot run safely.
     * Never throws.
     *
     * @return \Kumaro\Shield\Security\Hardening\HardeningAssessment|null
     */
    private function fresh_assessment(string $control_id)
    {
        try {
            return $this->assessments->assess($control_id);
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * @return bool|null Null when the desired code is unknown or comparison fails.
     */
    private function safe_desired_match(
        HardeningRecoveryPolicy $policy,
        string $current,
        string $desired
    ): ?bool {
        try {
            return $policy->matches_desired($current, $desired);
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * @return bool|null Null when before-state cannot be interpreted or comparison fails.
     */
    private function safe_before_match(
        HardeningRecoveryPolicy $policy,
        string $current,
        HardeningChangeJournalEntry $entry
    ): ?bool {
        try {
            return $policy->matches_before($current, $entry->before_state());
        } catch (\Throwable $e) {
            return null;
        }
    }

    private function indeterminate(
        string $journal_id,
        string $control_id,
        string $current,
        string $desired,
        HardeningRecoveryExplanation $explanation
    ): HardeningRecoveryAnalysis {
        return HardeningRecoveryAnalysis::create(
            $journal_id,
            $control_id,
            HardeningRecoveryClassification::indeterminate(),
            $current,
            $desired,
            false,
            false,
            HardeningRecoveryEligibility::not_eligible(),
            $explanation,
            self::utc_now()
        );
    }

    private function indeterminate_with_matches(
        string $journal_id,
        string $control_id,
        string $current,
        string $desired,
        bool $before_match,
        bool $desired_match,
        HardeningRecoveryExplanation $explanation
    ): HardeningRecoveryAnalysis {
        return HardeningRecoveryAnalysis::create(
            $journal_id,
            $control_id,
            HardeningRecoveryClassification::indeterminate(),
            $current,
            $desired,
            $before_match,
            $desired_match,
            HardeningRecoveryEligibility::not_eligible(),
            $explanation,
            self::utc_now()
        );
    }

    private function unsafe(
        string $journal_id,
        string $control_id,
        string $current,
        string $desired,
        bool $before_match,
        bool $desired_match,
        HardeningRecoveryPolicy $policy,
        HardeningRecoveryExplanation $explanation
    ): HardeningRecoveryAnalysis {
        return HardeningRecoveryAnalysis::create(
            $journal_id,
            $control_id,
            HardeningRecoveryClassification::unsafe_to_recover(),
            $current,
            $desired,
            $before_match,
            $desired_match,
            $policy->eligibility(),
            $explanation,
            self::utc_now()
        );
    }

    /**
     * Per-entry fallback when analysis itself fails
     * unexpectedly. Preserves entry identity; never throws.
     */
    private function fallback_indeterminate(HardeningChangeJournalEntry $entry): HardeningRecoveryAnalysis
    {
        try {
            $current = 'unknown';
            $desired = $entry->desired_state_code();
        } catch (\Throwable $e) {
            // Entry accessors are total in practice; this guard
            // keeps bulk analysis total even under misuse.
            return HardeningRecoveryAnalysis::create(
                'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                'debug_display',
                HardeningRecoveryClassification::indeterminate(),
                'unknown',
                'debug_display_off',
                false,
                false,
                HardeningRecoveryEligibility::not_eligible(),
                HardeningRecoveryExplanation::fresh_assessment_unavailable(),
                self::utc_now()
            );
        }

        return $this->indeterminate(
            $entry->id(),
            $entry->control_id(),
            $current,
            $desired,
            HardeningRecoveryExplanation::fresh_assessment_unavailable()
        );
    }

    private static function utc_now(): \DateTimeImmutable
    {
        return new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
    }
}
