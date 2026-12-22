<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

use Kumaro\Shield\Security\Hardening\HardeningAssessment;
use Kumaro\Shield\Security\Hardening\HardeningAssessmentService;
use Kumaro\Shield\Security\Hardening\Journal\HardeningChangeJournalEntry;
use Kumaro\Shield\Security\Hardening\Journal\HardeningChangeJournalRepository;
use Kumaro\Shield\Security\Hardening\Journal\HardeningJournalId;
use Kumaro\Shield\Security\Hardening\Journal\HardeningJournalVerification;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationPlan;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationPlanningService;

/**
 * Hardening remediation executor (M4.3 safety, M4.4 journal).
 *
 * The single narrow boundary where a validated request may lead
 * to a bounded mutation — and only after fresh reinspection,
 * stale-state rejection, explicit automatic eligibility, and
 * before-state capture all pass. Any uncertainty fails closed:
 * do not change anything. Only AUTOMATIC eligibility proceeds;
 * manual, unsupported, blocked, and indeterminate plans are
 * refused without mutation and without audit noise.
 *
 * One bounded flow per execution: fresh assessment, fresh plan,
 * stale comparison, eligibility gate, capture, durable journal
 * START (when a journal is configured — its failure prevents
 * mutation), one mutation, verification against the same M4.1
 * inspection semantics, one bounded rollback on verification
 * failure, journal finalization, then a bounded audit record
 * for mutation attempts only. Journal and audit health stay
 * independent of the security-state outcome: a stored change
 * is never undone or falsified merely because recording
 * failed.
 */
final class HardeningRemediationExecutor
{
    /**
     * @var HardeningAssessmentService
     */
    private $assessments;

    /**
     * @var HardeningRemediationPlanningService
     */
    private $planning;

    /**
     * @var HardeningAutomaticExecutionPolicy
     */
    private $policy;

    /**
     * @var array<string,HardeningMutationAdapter> Adapters keyed by control identifier.
     */
    private $adapters;

    /**
     * @var HardeningExecutionAuditRecorder
     */
    private $audit;

    /**
     * @var HardeningChangeJournalRepository|null Durable provenance; null preserves journal-free behavior.
     */
    private $journal;

    /**
     * @param array<mixed> $adapters One narrow adapter per executable control; each one is validated.
     * @param HardeningChangeJournalRepository|null $journal Optional durable change journal (M4.4).
     *
     * @throws \InvalidArgumentException When a non-adapter entry is given.
     * @throws \LogicException When two adapters claim one control.
     */
    public function __construct(
        HardeningAssessmentService $assessments,
        HardeningRemediationPlanningService $planning,
        HardeningAutomaticExecutionPolicy $policy,
        array $adapters,
        HardeningExecutionAuditRecorder $audit,
        ?HardeningChangeJournalRepository $journal = null
    ) {
        $mapped = [];

        foreach ($adapters as $adapter) {
            if (!$adapter instanceof HardeningMutationAdapter) {
                throw new \InvalidArgumentException(
                    'Execution adapters must implement HardeningMutationAdapter.'
                );
            }

            if (array_key_exists($adapter->control_id(), $mapped)) {
                throw new \LogicException(
                    sprintf('Duplicate execution adapter for control "%s".', $adapter->control_id()) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: internal domain identifier diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                );
            }

            $mapped[$adapter->control_id()] = $adapter;
        }

        $this->assessments = $assessments;
        $this->planning    = $planning;
        $this->policy      = $policy;
        $this->adapters    = $mapped;
        $this->audit       = $audit;
        $this->journal     = $journal;
    }

    public function execute(HardeningExecutionRequest $request): HardeningExecutionResult
    {
        $control_id = $request->control_id();
        $expected   = $request->expected_assessment();

        $fresh = $this->fresh_assessment($control_id);

        if ($fresh === null) {
            return $this->refusal(
                $control_id,
                HardeningExecutionStatus::indeterminate(),
                'Fresh assessment could not be completed safely.',
                'none',
                $expected->desired_state()
            );
        }

        if ($fresh->status()->value() === 'indeterminate') {
            return $this->refusal(
                $control_id,
                HardeningExecutionStatus::indeterminate(),
                'The current state could not be established safely.',
                'none',
                $fresh->desired_state()
            );
        }

        if ($fresh->status()->value() === 'unsupported') {
            return $this->refusal(
                $control_id,
                HardeningExecutionStatus::unsupported(),
                'The control does not apply in this environment.',
                'none',
                $fresh->desired_state()
            );
        }

        if ($fresh->status()->value() === 'compliant') {
            return $this->refusal(
                $control_id,
                HardeningExecutionStatus::not_required(),
                'No change required. The control already meets policy.',
                'none',
                $fresh->desired_state()
            );
        }

        $fresh_plan = $this->fresh_plan($fresh);

        if ($fresh_plan === null) {
            return $this->refusal(
                $control_id,
                HardeningExecutionStatus::indeterminate(),
                'A fresh remediation plan could not be completed safely.',
                'none',
                $fresh->desired_state()
            );
        }

        if ($this->is_stale($expected, $request->plan(), $fresh, $fresh_plan)) {
            return $this->refusal(
                $control_id,
                HardeningExecutionStatus::stale(),
                'The control state changed since planning. Nothing was changed.',
                'none',
                $fresh->desired_state()
            );
        }

        $eligibility = HardeningExecutionEligibilityResolver::resolve($fresh_plan, $this->policy);

        if (!$eligibility->is_automatic()) {
            return $this->refusal_for_eligibility($control_id, $eligibility->value(), $fresh);
        }

        if (!isset($this->adapters[$control_id])) {
            return $this->refusal(
                $control_id,
                HardeningExecutionStatus::indeterminate(),
                'No execution adapter is registered for this control.',
                'none',
                $fresh->desired_state()
            );
        }

        $adapter = $this->adapters[$control_id];

        try {
            $before = $adapter->capture_before_state();
        } catch (\Throwable $e) {
            return $this->refusal(
                $control_id,
                HardeningExecutionStatus::indeterminate(),
                'Previous state could not be captured safely.',
                'none',
                $fresh->desired_state()
            );
        }

        if ($before->control_id() !== $control_id) {
            return $this->refusal(
                $control_id,
                HardeningExecutionStatus::indeterminate(),
                'Captured state does not match this control.',
                'none',
                $fresh->desired_state()
            );
        }

        $journal_started = $this->start_journal($control_id, $fresh, $before);

        if ($this->journal !== null && $journal_started === null) {
            return $this->refusal(
                $control_id,
                HardeningExecutionStatus::indeterminate(),
                'Change journal could not be started. Nothing was changed.',
                'none',
                $fresh->desired_state(),
                false,
                null
            );
        }

        $journal_id = $journal_started !== null ? $journal_started->id() : null;

        try {
            $adapter->apply();
        } catch (\Throwable $e) {
            $audit_recorded   = $this->record_audit($control_id, HardeningExecutionStatus::failed(), $fresh);
            $journal_recorded = $this->finalize_journal(
                $journal_started,
                $journal_started !== null
                    ? $journal_started->finalize_failed(self::utc_now(), $audit_recorded)
                    : null
            );

            return $this->completed_result(
                $control_id,
                HardeningExecutionStatus::failed(),
                'The change could not be applied safely.',
                $fresh,
                $audit_recorded,
                $journal_recorded,
                $journal_id
            );
        }

        $verification = $this->verification_outcome($control_id);

        if ($verification->value() === HardeningJournalVerification::COMPLIANT) {
            $audit_recorded   = $this->record_audit($control_id, HardeningExecutionStatus::applied(), $fresh);
            $journal_recorded = $this->finalize_journal(
                $journal_started,
                $journal_started !== null
                    ? $journal_started->finalize_applied(self::utc_now(), $audit_recorded)
                    : null
            );

            return $this->completed_result(
                $control_id,
                HardeningExecutionStatus::applied(),
                'The control now meets policy.',
                $fresh,
                $audit_recorded,
                $journal_recorded,
                $journal_id
            );
        }

        try {
            $adapter->rollback($before);
        } catch (\Throwable $e) {
            $audit_recorded   = $this->record_audit($control_id, HardeningExecutionStatus::rollback_failed(), $fresh);
            $journal_recorded = $this->finalize_journal(
                $journal_started,
                $journal_started !== null
                    ? $journal_started->finalize_rollback_failed($verification, self::utc_now(), $audit_recorded)
                    : null
            );

            return $this->completed_result(
                $control_id,
                HardeningExecutionStatus::rollback_failed(),
                'The change could not be verified and the previous state could not be restored.',
                $fresh,
                $audit_recorded,
                $journal_recorded,
                $journal_id
            );
        }

        $this->fresh_assessment($control_id);

        $audit_recorded   = $this->record_audit($control_id, HardeningExecutionStatus::rolled_back(), $fresh);
        $journal_recorded = $this->finalize_journal(
            $journal_started,
            $journal_started !== null
                ? $journal_started->finalize_rolled_back($verification, self::utc_now(), $audit_recorded)
                : null
        );

        return $this->completed_result(
            $control_id,
            HardeningExecutionStatus::rolled_back(),
            'The change was reverted after verification failed.',
            $fresh,
            $audit_recorded,
            $journal_recorded,
            $journal_id
        );
    }

    /**
     * Fresh bounded assessment, or null when it cannot be
     * completed safely. Never throws.
     */
    private function fresh_assessment(string $control_id): ?HardeningAssessment
    {
        try {
            return $this->assessments->assess($control_id);
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * Fresh plan, or null on failure. Never throws.
     */
    private function fresh_plan(HardeningAssessment $fresh): ?HardeningRemediationPlan
    {
        try {
            return $this->planning->plan($fresh);
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * Whether the submitted plan no longer describes the fresh
     * world: current or desired state moved, or the proposal
     * itself (status, capability, action kind) differs.
     */
    private function is_stale(
        HardeningAssessment $expected,
        HardeningRemediationPlan $submitted_plan,
        HardeningAssessment $fresh,
        HardeningRemediationPlan $fresh_plan
    ): bool {
        if ($expected->current_state() !== $fresh->current_state()) {
            return true;
        }

        if ($expected->desired_state() !== $fresh->desired_state()) {
            return true;
        }

        if ($submitted_plan->status()->value() !== $fresh_plan->status()->value()) {
            return true;
        }

        if ($submitted_plan->capability()->value() !== $fresh_plan->capability()->value()) {
            return true;
        }

        return $this->action_kind($submitted_plan) !== $this->action_kind($fresh_plan);
    }

    private function action_kind(HardeningRemediationPlan $plan): string
    {
        $action = $plan->action();

        if ($action === null) {
            return 'none';
        }

        return $action->action_type();
    }

    private function refusal_for_eligibility(
        string $control_id,
        string $eligibility,
        HardeningAssessment $fresh
    ): HardeningExecutionResult {
        switch ($eligibility) {
            case HardeningExecutionEligibility::NOT_REQUIRED:
                return $this->refusal(
                    $control_id,
                    HardeningExecutionStatus::not_required(),
                    'No change required. The control already meets policy.',
                    'none',
                    $fresh->desired_state()
                );
            case HardeningExecutionEligibility::BLOCKED:
                return $this->refusal(
                    $control_id,
                    HardeningExecutionStatus::blocked(),
                    'Execution is blocked. A required precondition is not met.',
                    'none',
                    $fresh->desired_state()
                );
            case HardeningExecutionEligibility::INDETERMINATE:
                return $this->refusal(
                    $control_id,
                    HardeningExecutionStatus::indeterminate(),
                    'Execution safety could not be established.',
                    'none',
                    $fresh->desired_state()
                );
            default:
                break;
        }

        if ($eligibility === HardeningExecutionEligibility::MANUAL_ONLY) {
            return $this->refusal(
                $control_id,
                HardeningExecutionStatus::unsupported(),
                'Automatic execution is not available for this control.',
                'none',
                $fresh->desired_state()
            );
        }

        return $this->refusal(
            $control_id,
            HardeningExecutionStatus::unsupported(),
            'No safe execution strategy exists for this control.',
            'none',
            $fresh->desired_state()
        );
    }

    /**
     * Verification uses the same inspection semantics as
     * assessment: only a fresh compliant read counts as proof.
     * A successful write call alone never does.
     */
    private function verification_outcome(string $control_id): HardeningJournalVerification
    {
        $verify = $this->fresh_assessment($control_id);

        if ($verify === null || $verify->status()->value() === 'indeterminate') {
            return HardeningJournalVerification::indeterminate();
        }

        if ($verify->status()->value() === 'compliant') {
            return HardeningJournalVerification::compliant();
        }

        if ($verify->status()->value() === 'unsupported') {
            return HardeningJournalVerification::unsupported();
        }

        return HardeningJournalVerification::non_compliant();
    }

    /**
     * Persist durable intent before mutation. Any failure —
     * including identifier randomness trouble — fails closed:
     * no journal, no mutation. Never throws.
     */
    private function start_journal(
        string $control_id,
        HardeningAssessment $fresh,
        HardeningBeforeState $before
    ): ?HardeningChangeJournalEntry
    {
        if ($this->journal === null) {
            return null;
        }

        try {
            $started = HardeningChangeJournalEntry::start(
                HardeningJournalId::generate(),
                $control_id,
                $fresh->desired_state(),
                $before,
                self::utc_now()
            );

            $this->journal->start($started);

            return $started;
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * Persist the final outcome for a started entry. A
     * finalization failure never falsifies the truthful
     * execution result — it only marks journal health
     * degraded. Never throws.
     */
    private function finalize_journal(
        ?HardeningChangeJournalEntry $started,
        ?HardeningChangeJournalEntry $completed
    ): bool {
        if ($started === null || $completed === null) {
            // No journal entry was started, so there is no
            // journal health to report; an inconsistent pair
            // degrades safely rather than crashing.
            return $started === null && $completed === null;
        }

        if ($this->journal === null) {
            return true;
        }

        try {
            $this->journal->complete($started->id(), $completed);

            return true;
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: hardening change journal could not be finalized.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); journal/audit durability loss is reported honestly (false) and must stay visible.

            return false;
        }
    }

    private function refusal(
        string $control_id,
        HardeningExecutionStatus $status,
        string $explanation,
        string $previous,
        string $desired,
        bool $journal_recorded = true,
        ?string $journal_id = null
    ): HardeningExecutionResult {
        return HardeningExecutionResult::create($control_id, $status, $explanation, $previous, $desired, true, $journal_recorded, $journal_id);
    }

    /**
     * Terminal mutation-attempt outcome with a bounded audit
     * record. Audit storage failure marks the result degraded
     * without undoing the stored change.
     */
    private function record_audit(
        string $control_id,
        HardeningExecutionStatus $status,
        HardeningAssessment $fresh
    ): bool {
        try {
            $this->audit->record(
                HardeningExecutionAudit::create(
                    $control_id,
                    $status->value(),
                    $fresh->current_state(),
                    $fresh->desired_state()
                )
            );

            return true;
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: hardening execution audit could not be recorded.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); journal/audit durability loss is reported honestly (false) and must stay visible.

            return false;
        }
    }

    private function completed_result(
        string $control_id,
        HardeningExecutionStatus $status,
        string $explanation,
        HardeningAssessment $fresh,
        bool $audit_recorded,
        bool $journal_recorded,
        ?string $journal_id
    ): HardeningExecutionResult {
        return HardeningExecutionResult::create(
            $control_id,
            $status,
            $explanation,
            $fresh->current_state(),
            $fresh->desired_state(),
            $audit_recorded,
            $journal_recorded,
            $journal_id
        );
    }

    private static function utc_now(): \DateTimeImmutable
    {
        return new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
    }
}
