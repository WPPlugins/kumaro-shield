<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Admin;

use Kumaro\Shield\Authorization\Authorization;
use Kumaro\Shield\Security\Findings\Finding;
use Kumaro\Shield\Security\Findings\FindingAuthorizationException;
use Kumaro\Shield\Security\Findings\FindingService;
use Kumaro\Shield\Security\Findings\FindingTransitionException;
use Kumaro\Shield\Security\Scanner\Composition\ScanEvaluationReport;
use Kumaro\Shield\Security\Scanner\Run\Clock;
use Kumaro\Shield\Security\Scanner\Run\ContinuationScheduler;
use Kumaro\Shield\Security\Scanner\Run\ScanId;
use Kumaro\Shield\Security\Scanner\Run\ScanProgressSnapshot;
use Kumaro\Shield\Security\Scanner\Run\ScanRunner;
use Kumaro\Shield\Security\Scanner\Run\ScanRunException;
use Kumaro\Shield\Security\Scanner\Run\ScanRunRepository;
use Kumaro\Shield\Security\Scanner\Run\ScanRunStatus;
use Kumaro\Shield\Security\Scanner\Run\ScanScope;
use Kumaro\Shield\Security\Scanner\Run\ScanStartOutcome;
use Kumaro\Shield\Security\Scanner\Run\ScanStartService;
use Kumaro\Shield\Security\Scanner\Run\ScheduledScanRequest;
use Kumaro\Shield\Security\ScanScheduling\WordPressScanProgressStore;
use Kumaro\Shield\Support\RequestSanitization;

/**
 * Scan administration POST controller (WP1-A: F-17 start surface,
 * safe cancellation, finding acknowledgement).
 *
 * One POST family on the settings page, recognized by the
 * kumaro_shield_scan_action field. Order per action:
 * capability → nonce → bounded input validation → single
 * domain call → bounded notice code. Nothing here runs scan
 * batches inline: starting and resuming only schedule the
 * cron-driven continuation, so an admin POST can never time
 * out on scan work.
 */
final class ScanAdminController
{
    public const NONCE_ACTION = 'kumaro_shield_scan';
    public const NONCE_FIELD  = 'kumaro_shield_scan_nonce';

    public const FIELD_ACTION     = 'kumaro_shield_scan_action';
    public const FIELD_RUN_ID     = 'kumaro_shield_scan_run_id';
    public const FIELD_FINDING_ID = 'kumaro_shield_finding_id';
    public const FIELD_REASON     = 'kumaro_shield_finding_reason';

    public const ACTION_START        = 'start';
    public const ACTION_RESUME       = 'resume';
    public const ACTION_CANCEL       = 'cancel';
    public const ACTION_ACKNOWLEDGE  = 'acknowledge';

    /**
     * First-tick delay after start/resume: prompt without
     * stacking duplicate work ahead of the 60s chain links.
     */
    public const FIRST_TICK_DELAY_SECONDS = 30;

    /**
     * @var Authorization
     */
    private $authorization;

    /**
     * @var ScanStartService
     */
    private $start_service;

    /**
     * @var ScanRunner
     */
    private $runner;

    /**
     * @var ScanRunRepository
     */
    private $runs;

    /**
     * @var ContinuationScheduler
     */
    private $scheduler;

    /**
     * @var FindingService
     */
    private $findings;

    /**
     * @var callable Current administrator ID: (): int.
     */
    private $current_user_id;

    /**
     * @var callable|null Lifecycle audit sink:
     *     function(string $event, string $run_id, string $reason): void.
     */
    private $audit;

    /**
     * @var WordPressScanProgressStore
     */
    private $progress;

    /**
     * @var Clock
     */
    private $clock;

    public function __construct(
        Authorization $authorization,
        ScanStartService $start_service,
        ScanRunner $runner,
        ScanRunRepository $runs,
        ContinuationScheduler $scheduler,
        FindingService $findings,
        callable $current_user_id,
        WordPressScanProgressStore $progress,
        Clock $clock,
        ?callable $audit = null
    ) {
        $this->authorization = $authorization;
        $this->start_service = $start_service;
        $this->runner        = $runner;
        $this->runs          = $runs;
        $this->scheduler     = $scheduler;
        $this->findings      = $findings;
        $this->current_user_id = $current_user_id;
        $this->progress      = $progress;
        $this->clock         = $clock;
        $this->audit         = $audit;
    }

    /**
     * @param array<mixed> $post
     */
    public static function is_scan_submission(array $post): bool
    {
        // Presence, not isset: intake extraction encodes a
        // present-but-invalid action as a null marker, which must
        // still route here and fail closed in handle().
        return array_key_exists(self::FIELD_ACTION, $post);
    }

    /**
     * @param array<mixed> $post Allowlist-extracted POST-like payload
     *     (see RequestSanitization::pick()); whole raw snapshots must
     *     not be passed.
     */
    public function handle(array $post, callable $nonce_verifier): ScanAdminResult
    {
        // CTO-RC09-06: authorization first. Capability verification
        // precedes ALL action-specific processing (including action
        // parsing) inside the handler, so an unauthorized request
        // can cause no scanner side effect of any kind. The
        // dispatch boundary keeps only presence-based routing
        // (is_scan_submission) before this point.
        if (!$this->authorization->can_manage()) {
            return ScanAdminResult::done('scan-not-allowed', ScanAdminResult::KIND_ERROR);
        }

        $action = RequestSanitization::text(
            isset($post[self::FIELD_ACTION]) ? $post[self::FIELD_ACTION] : null,
            32
        );

        if ($action !== self::ACTION_START
            && $action !== self::ACTION_RESUME
            && $action !== self::ACTION_CANCEL
            && $action !== self::ACTION_ACKNOWLEDGE
        ) {
            return ScanAdminResult::ignored();
        }

        $nonce = RequestSanitization::text(
            isset($post[self::NONCE_FIELD]) ? $post[self::NONCE_FIELD] : null
        );

        if ($nonce === null) {
            return ScanAdminResult::done('scan-nonce-invalid', ScanAdminResult::KIND_ERROR);
        }

        try {
            $verified = (bool) call_user_func($nonce_verifier, $nonce, self::NONCE_ACTION);
        } catch (\Throwable $exception) {
            return ScanAdminResult::done('scan-nonce-invalid', ScanAdminResult::KIND_ERROR);
        }

        if (!$verified) {
            return ScanAdminResult::done('scan-nonce-invalid', ScanAdminResult::KIND_ERROR);
        }

        if ($action === self::ACTION_START) {
            return $this->handle_start();
        }

        if ($action === self::ACTION_RESUME) {
            return $this->handle_resume();
        }

        if ($action === self::ACTION_CANCEL) {
            return $this->handle_cancel($post);
        }

        return $this->handle_acknowledge($post);
    }

    private function handle_start(): ScanAdminResult
    {
        try {
            $outcome = $this->start_service->start(ScanScope::full());
        } catch (ScanRunException $exception) {
            return ScanAdminResult::done('scan-unavailable', ScanAdminResult::KIND_ERROR);
        } catch (\Throwable $exception) {
            return ScanAdminResult::done('action-failed', ScanAdminResult::KIND_ERROR);
        }

        if ($outcome->status() === ScanStartOutcome::BUSY_EXISTING) {
            return ScanAdminResult::done('scan-already-running', ScanAdminResult::KIND_INFO);
        }

        $run_id = $outcome->run()->id();

        $this->emit_audit('scan.started', $run_id, ScanRunStatus::QUEUED);

        if (!$this->schedule_first_tick($run_id)) {
            return ScanAdminResult::done('scan-schedule-failed', ScanAdminResult::KIND_ERROR);
        }

        return ScanAdminResult::done('scan-started', ScanAdminResult::KIND_SUCCESS);
    }

    private function handle_resume(): ScanAdminResult
    {
        try {
            $active = $this->runs->find_active_for_scope(ScanScope::full());
        } catch (\Throwable $exception) {
            return ScanAdminResult::done('action-failed', ScanAdminResult::KIND_ERROR);
        }

        if ($active === null) {
            return ScanAdminResult::done('scan-nothing-to-resume', ScanAdminResult::KIND_INFO);
        }

        if (ScanRunStatus::is_terminal($active->status())) {
            return ScanAdminResult::done('scan-already-finished', ScanAdminResult::KIND_INFO);
        }

        if (!$this->schedule_first_tick($active->id())) {
            return ScanAdminResult::done('scan-schedule-failed', ScanAdminResult::KIND_ERROR);
        }

        return ScanAdminResult::done('scan-resumed', ScanAdminResult::KIND_SUCCESS);
    }

    /**
     * @param array<mixed> $post
     */
    private function handle_cancel(array $post): ScanAdminResult
    {
        $run_id = RequestSanitization::text(
            isset($post[self::FIELD_RUN_ID]) ? $post[self::FIELD_RUN_ID] : null,
            64
        );

        if ($run_id === null) {
            return ScanAdminResult::done('scan-invalid', ScanAdminResult::KIND_ERROR);
        }

        try {
            ScanId::assert_valid($run_id);
        } catch (ScanRunException $exception) {
            return ScanAdminResult::done('scan-invalid', ScanAdminResult::KIND_ERROR);
        }

        try {
            $cancelled = $this->runner->cancel($run_id);
        } catch (ScanRunException $exception) {
            return ScanAdminResult::done('scan-cancel-failed', ScanAdminResult::KIND_ERROR);
        } catch (\Throwable $exception) {
            return ScanAdminResult::done('action-failed', ScanAdminResult::KIND_ERROR);
        }

        try {
            $this->scheduler->clear($run_id);
        } catch (\Throwable $exception) {
            // Stray continuation events stay inert: the service
            // refuses cancelled runs before any scan work.
        }

        // Replace any stale snapshot so the status view reads
        // the cancellation (a cancelled run is incomplete by
        // definition, hence the not-evaluated report). Best
        // effort: the cancellation itself is already durable.
        try {
            $this->progress->write(
                ScanProgressSnapshot::create(
                    $cancelled->id(),
                    ScanRunStatus::CANCELLED,
                    $cancelled->entries(),
                    $cancelled->directories(),
                    $cancelled->batch_count(),
                    null,
                    null,
                    ScanEvaluationReport::empty('not_evaluated')->to_array(),
                    $this->clock->now()
                )
            );
        } catch (\Throwable $exception) {
            // Presentation only; the cancellation stands.
        }

        $this->emit_audit('scan.cancelled', $run_id, ScanRunStatus::CANCELLED);

        return ScanAdminResult::done('scan-cancelled', ScanAdminResult::KIND_SUCCESS);
    }

    /**
     * @param array<mixed> $post
     */
    private function handle_acknowledge(array $post): ScanAdminResult
    {
        $raw_id = RequestSanitization::text(
            isset($post[self::FIELD_FINDING_ID]) ? $post[self::FIELD_FINDING_ID] : null,
            24
        );

        if ($raw_id === null || !ctype_digit($raw_id)) {
            return ScanAdminResult::done('finding-invalid', ScanAdminResult::KIND_ERROR);
        }

        // Overflow-proof identifier gate (CTO-RC09-04): digit
        // strings beyond the platform PHP_INT_MAX must be rejected
        // outright, never cast into a saturated value that could
        // name another record. Bounds derive from PHP_INT_MAX
        // itself, so 32-bit platforms reject above 2147483647.
        $id_digits = ltrim($raw_id, '0');
        $id_max    = (string) PHP_INT_MAX;

        if ($id_digits === '' || strlen($id_digits) > strlen($id_max) || (strlen($id_digits) === strlen($id_max) && strcmp($id_digits, $id_max) > 0) || (int) $raw_id < 1) {
            return ScanAdminResult::done('finding-invalid', ScanAdminResult::KIND_ERROR);
        }

        $reason = RequestSanitization::textarea(
            isset($post[self::FIELD_REASON]) ? $post[self::FIELD_REASON] : null,
            Finding::MAX_REVIEW_REASON_LENGTH
        );

        if ($reason === null) {
            return ScanAdminResult::done('finding-invalid', ScanAdminResult::KIND_ERROR);
        }

        $reason = trim($reason);

        if ($reason === '' || strlen($reason) > Finding::MAX_REVIEW_REASON_LENGTH) {
            return ScanAdminResult::done('finding-invalid', ScanAdminResult::KIND_ERROR);
        }

        try {
            $user_id = call_user_func($this->current_user_id);
        } catch (\Throwable $exception) {
            return ScanAdminResult::done('action-failed', ScanAdminResult::KIND_ERROR);
        }

        if (!is_int($user_id) || $user_id < 1) {
            return ScanAdminResult::done('scan-not-allowed', ScanAdminResult::KIND_ERROR);
        }

        try {
            $this->findings->acknowledge((int) $raw_id, $user_id, $reason);
        } catch (FindingAuthorizationException $exception) {
            return ScanAdminResult::done('scan-not-allowed', ScanAdminResult::KIND_ERROR);
        } catch (FindingTransitionException $exception) {
            return ScanAdminResult::done('finding-ack-failed', ScanAdminResult::KIND_ERROR);
        } catch (\Throwable $exception) {
            return ScanAdminResult::done('finding-ack-failed', ScanAdminResult::KIND_ERROR);
        }

        return ScanAdminResult::done('finding-acknowledged', ScanAdminResult::KIND_SUCCESS);
    }

    private function schedule_first_tick(string $run_id): bool
    {
        try {
            return $this->scheduler->schedule(
                ScheduledScanRequest::create($run_id, self::FIRST_TICK_DELAY_SECONDS)
            );
        } catch (\Throwable $exception) {
            return false;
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
            // Audit dispatch failure never corrupts the action.
        }
    }
}
