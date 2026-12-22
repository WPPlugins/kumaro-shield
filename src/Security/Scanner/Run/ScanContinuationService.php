<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

/**
 * Continuation orchestrator (M5.10 foundation).
 *
 * Answers "how does an already-authorized scan continue safely
 * across multiple PHP requests?" — one bounded batch per
 * invocation, then a scheduled continuation while PAUSED.
 *
 * Safety is layered, never scheduler-only:
 * - the callback validates the run ID and reloads authoritative
 *   repository state (event args are never trusted);
 * - terminal (COMPLETED/PARTIAL/FAILED) and CANCELLED runs
 *   perform no scan work, and a stale callback can neither
 *   resurrect them nor rewind a live run (version CAS plus
 *   lease token/generation inside the runner refuse it);
 * - a live foreign lease means another worker is active: the
 *   callback returns busy without executing concurrently (and
 *   re-ensures a pending continuation so the chain survives);
 * - an expired lease is adoptable, so a crashed worker never
 *   leaves a permanently stuck run (replay before the cursor
 *   save repeats work the finding layer dedups; resume after
 *   the save continues from persisted state);
 * - a pending continuation is ensured both BEFORE and AFTER
 *   each batch, so a mid-batch crash (which consumes the
 *   triggering event) still leaves a live chain: the pending
 *   event fires, adopts the expired lease, and progresses;
 * - a failed continuation schedule is reported explicitly
 *   (SCHEDULER_FAILED, run stays PAUSED for manual recovery),
 *   never a false success.
 *
 * Every schedule is preceded by an is-scheduled check, so
 * duplicate events can never stack up: steady state is at most
 * one pending continuation per paused run, and even a duplicate
 * firing is harmless (lease + run-state CAS refuse double
 * progression).
 *
 * Scheduling is orchestration only: every batch remains subject
 * to all existing coverage/resource rules (SCHEDULING !=
 * SCANNER_TRUTH). No periodic policy lives here — manual start
 * plus automatic continuation of already-started scans only.
 *
 * WP1-A evaluation seams (both optional, both null by default —
 * null preserves the qualified inventory-only behavior exactly):
 * - $emit_provider builds the per-batch entry consumer evaluated
 *   by the runner's $emit seam (fresh consumer per batch, so
 *   per-batch evaluator state never leaks across batches). A
 *   throwing provider fails visibly before any batch work: the
 *   batch never runs evaluator-less, so evidence can never be
 *   silently skipped by a broken provider.
 * - $batch_observer runs after every executed batch (paused,
 *   failed, terminal — never after a refusal without work) for
 *   progress persistence and completion hygiene. Observer
 *   failure is fail-visible (error_log) and never corrupts the
 *   already-durable batch outcome.
 */
final class ScanContinuationService
{
    /**
     * @var ScanRunner
     */
    private $runner;

    /**
     * @var ScanRunRepository
     */
    private $repository;

    /**
     * @var ContinuationScheduler
     */
    private $scheduler;

    /**
     * @var Clock
     */
    private $clock;

    /**
     * @var callable|null Optional audit sink
     *   `function(string $event, string $run_id, string $reason): void`.
     *   Dispatch failure never corrupts run state.
     */
    private $audit;

    /**
     * @var callable|null Optional per-batch emit provider
     *   `function(string $run_id): ?callable`.
     */
    private $emit_provider;

    /**
     * @var callable|null Optional post-batch observer
     *   `function(string $run_id, ScanBatchResult $result): void`.
     */
    private $batch_observer;

    /**
     * @param callable|null $audit
     * @param callable|null $emit_provider
     * @param callable|null $batch_observer
     */
    public function __construct(
        ScanRunner $runner,
        ScanRunRepository $repository,
        ContinuationScheduler $scheduler,
        Clock $clock,
        ?callable $audit = null,
        ?callable $emit_provider = null,
        ?callable $batch_observer = null
    ) {
        $this->runner         = $runner;
        $this->repository     = $repository;
        $this->scheduler      = $scheduler;
        $this->clock          = $clock;
        $this->audit          = $audit;
        $this->emit_provider  = $emit_provider;
        $this->batch_observer = $batch_observer;
    }

    /**
     * Handle one continuation callback for a run identifier.
     *
     * Exactly one bounded batch at most; never more. Malformed
     * identifiers are rejected safely without touching storage.
     */
    public function handle(string $run_id): ContinuationOutcome
    {
        try {
            ScanId::assert_valid($run_id);
        } catch (ScanRunException $exception) {
            return ContinuationOutcome::create(
                ContinuationOutcome::INVALID,
                $run_id,
                'unknown',
                ScheduleDecision::REASON_INVALID_REQUEST,
                false
            );
        }

        try {
            $run = $this->repository->get($run_id);
        } catch (ScanRunException $exception) {
            // Stored row failed validation (cursor tamper): fail
            // closed without traversal; the run stays non-terminal
            // for explicit cancellation (manual recovery).
            return ContinuationOutcome::create(
                ContinuationOutcome::INVALID,
                $run_id,
                'unknown',
                ScheduleDecision::REASON_CURSOR_INVALID,
                false
            );
        }

        if ($run === null) {
            return ContinuationOutcome::create(
                ContinuationOutcome::NOOP_UNKNOWN,
                $run_id,
                'unknown',
                ScheduleDecision::REASON_RUN_NOT_FOUND,
                false
            );
        }

        $status = $run->status();

        if ($status === ScanRunStatus::CANCELLED) {
            // Best-effort stray-link cleanup; a missed clear stays
            // inert (the guard above refuses it before any work).
            $this->clear_pending($run_id);

            return ContinuationOutcome::create(
                ContinuationOutcome::NOOP_CANCELLED,
                $run_id,
                $status,
                ScheduleDecision::REASON_CANCELLED,
                false
            );
        }

        if (ScanRunStatus::is_terminal($status)) {
            return ContinuationOutcome::create(
                ContinuationOutcome::NOOP_TERMINAL,
                $run_id,
                $status,
                ScheduleDecision::REASON_TERMINAL,
                false
            );
        }

        $lease = $run->lease();

        if ($lease !== null && $lease->is_live($this->clock->now())) {
            // Another worker is genuinely active: do not execute
            // concurrently. Re-ensure the chain so a crash of the
            // holder still leaves a live continuation behind.
            if (!$this->is_pending($run_id)) {
                $this->schedule_new($run_id);
            }

            return ContinuationOutcome::create(
                ContinuationOutcome::NOOP_BUSY,
                $run_id,
                $status,
                ScheduleDecision::REASON_LEASE_BUSY,
                $this->is_pending($run_id)
            );
        }

        // Pre-batch chain link: a mid-batch crash consumes the
        // triggering event, so the next link must already exist.
        // Best-effort: a missing link here is re-attempted after
        // the batch, where failure is reported explicitly.
        if (!$this->is_pending($run_id)) {
            $this->schedule_new($run_id);
        }

        // Resolve the batch consumer before any scan work: a
        // broken provider fails visibly here (propagates to the
        // cron boundary's error_log) instead of running an
        // evaluator-less batch that would silently skip evidence.
        $emit = null;

        if ($this->emit_provider !== null) {
            $emit = call_user_func($this->emit_provider, $run_id);

            if ($emit !== null && !is_callable($emit)) {
                throw new ScanRunException('Scan emit provider must return a callable or null.');
            }
        }

        try {
            $result = $this->runner->run_next_batch($run_id, $emit);
        } catch (ScanRunException $exception) {
            return ContinuationOutcome::create(
                ContinuationOutcome::INVALID,
                $run_id,
                $status,
                ScheduleDecision::REASON_CURSOR_INVALID,
                $this->is_pending($run_id)
            );
        }

        $after = $result->run_status();

        if ($after === ScanRunStatus::PAUSED) {
            $this->observe_batch($run_id, $result);

            // Post-batch chain link: the pre-batch event may have
            // been consumed concurrently while this batch ran. A
            // standing link means this callback queued nothing new.
            if ($this->is_pending($run_id)) {
                return ContinuationOutcome::create(
                    ContinuationOutcome::PROGRESSED_PAUSED,
                    $run_id,
                    $after,
                    ScheduleDecision::REASON_ALREADY_SCHEDULED,
                    true
                );
            }

            if (!$this->schedule_new($run_id)) {
                $this->emit_audit('scan.continuation_failed', $run_id, ScheduleDecision::REASON_SCHEDULER_FAILED);

                return ContinuationOutcome::create(
                    ContinuationOutcome::SCHEDULER_FAILED,
                    $run_id,
                    $after,
                    ScheduleDecision::REASON_SCHEDULER_FAILED,
                    false
                );
            }

            return ContinuationOutcome::create(
                ContinuationOutcome::PROGRESSED_PAUSED,
                $run_id,
                $after,
                ScheduleDecision::REASON_PAUSED,
                true
            );
        }

        if ($after === ScanRunStatus::FAILED) {
            $this->observe_batch($run_id, $result);
            $this->clear_pending($run_id);
            $this->emit_audit('scan.failed', $run_id, $result->failure_code() === null ? 'failed' : $result->failure_code());

            return ContinuationOutcome::create(
                ContinuationOutcome::RUN_FAILED,
                $run_id,
                $after,
                'failed',
                false
            );
        }

        if (ScanRunStatus::is_terminal($after)) {
            $this->observe_batch($run_id, $result);

            // Best-effort pending-event cleanup; correctness does
            // not rely on it (any stray callback no-ops above).
            $this->clear_pending($run_id);
            $this->emit_audit($after === ScanRunStatus::COMPLETED ? 'scan.completed' : 'scan.partial', $run_id, $after);

            return ContinuationOutcome::create(
                ContinuationOutcome::PROGRESSED_TERMINAL,
                $run_id,
                $after,
                ScheduleDecision::REASON_TERMINAL,
                false
            );
        }

        // The runner refused without progressing (busy/cancelled/
        // conflict observed between our guard and its lease): no
        // scan work happened; the chain link from before the
        // attempt still stands.
        $pending = $this->is_pending($run_id);

        if ($after === ScanRunStatus::CANCELLED) {
            $this->clear_pending($run_id);

            return ContinuationOutcome::create(
                ContinuationOutcome::NOOP_CANCELLED,
                $run_id,
                $after,
                ScheduleDecision::REASON_CANCELLED,
                false
            );
        }

        return ContinuationOutcome::create(
            ContinuationOutcome::NOOP_BUSY,
            $run_id,
            $after,
            $result->failure_code() === null ? ScheduleDecision::REASON_LEASE_BUSY : $result->failure_code(),
            $pending
        );
    }

    /**
     * Server-cron / manual-recovery boundary: run one bounded
     * batch for each resumable PAUSED run, up to $limit runs.
     * No shell, no traffic dependence — the same idempotent
     * handle() path as the cron callback.
     *
     * @param int $limit 1..100.
     *
     * @return ContinuationOutcome[]
     *
     * @throws ScanRunException On out-of-bound limits.
     */
    public function resume_pending(int $limit): array
    {
        if ($limit < 1 || $limit > 100) {
            throw new ScanRunException('Pending-resume limit is outside the bound.');
        }

        $outcomes = [];

        foreach ($this->repository->find_resumable($limit) as $run) {
            $outcomes[] = $this->handle($run->id());
        }

        return $outcomes;
    }

    /**
     * Schedule one continuation without checking first (callers
     * check is_pending so duplicates never stack). Best-effort —
     * false means the chain link is missing and the caller must
     * report it explicitly.
     */
    private function schedule_new(string $run_id): bool
    {
        try {
            return $this->scheduler->schedule(
                ScheduledScanRequest::create($run_id, ScanSchedulePolicy::DEFAULT_CONTINUATION_DELAY_SECONDS)
            );
        } catch (\Throwable $exception) {
            return false;
        }
    }

    private function is_pending(string $run_id): bool
    {
        try {
            return $this->scheduler->is_scheduled($run_id);
        } catch (\Throwable $exception) {
            return false;
        }
    }

    private function clear_pending(string $run_id): void
    {
        try {
            $this->scheduler->clear($run_id);
        } catch (\Throwable $exception) {
            // Stray events stay inert: the terminal guard refuses
            // them before any scan work.
        }
    }

    private function emit_audit(string $event, string $run_id, string $reason): void
    {
        if ($this->audit === null) {
            return;
        }

        try {
            call_user_func($this->audit, $event, $run_id, $reason);
        } catch (\Throwable $exception) {
            // Audit dispatch failure must not corrupt run state.
        }
    }

    private function observe_batch(string $run_id, ScanBatchResult $result): void
    {
        if ($this->batch_observer === null) {
            return;
        }

        try {
            call_user_func($this->batch_observer, $run_id, $result);
        } catch (\Throwable $exception) {
            // The batch outcome is already durable: observer
            // failure is fail-visible, never state-corrupting.
            error_log('Kumaro Shield: scan batch observer failed; run state unaffected.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the batch outcome is already durable, observer failure is visible-only by design.
        }
    }
}
