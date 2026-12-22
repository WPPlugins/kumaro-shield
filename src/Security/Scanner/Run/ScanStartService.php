<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

/**
 * Manual scan-start service (M5.10 foundation).
 *
 * The internal start boundary: exactly one active scan per scope.
 * A start request over a scope that already has a QUEUED, RUNNING
 * or PAUSED run returns that run (BUSY_EXISTING) — duplicates are
 * structurally impossible, regardless of trigger source (manual,
 * cron, server cron, WP-CLI all share this gate). The repository
 * create path re-enforces the same gate atomically (unique active
 * scope), so even a check-then-create race converges: a lost race
 * surfaces as SCOPE_BUSY and this service re-reads the winner.
 * Starting changes no evidence semantics: the runner still
 * enforces every coverage/resource rule on the first batch.
 *
 * No HTTP surface, no capability check here — authorization lives
 * at the caller (admin endpoint) boundary, never in the domain.
 */
final class ScanStartService
{
    /**
     * @var ScanRunner
     */
    private $runner;

    /**
     * @var ScanRunRepository
     */
    private $repository;

    public function __construct(ScanRunner $runner, ScanRunRepository $repository)
    {
        $this->runner     = $runner;
        $this->repository = $repository;
    }

    /**
     * @throws ScanRunException SCOPE_UNAVAILABLE when the scope has
     *   no traversable roots (propagated from the runner).
     * @throws \Exception When the system CSPRNG fails.
     */
    public function start(ScanScope $scope): ScanStartOutcome
    {
        $active = $this->repository->find_active_for_scope($scope);

        if ($active !== null) {
            return ScanStartOutcome::create(ScanStartOutcome::BUSY_EXISTING, $active);
        }

        try {
            $run = $this->runner->begin_scope($scope);
        } catch (ScanRunException $exception) {
            if ($exception->error_code() !== ScanErrorCode::SCOPE_BUSY) {
                throw $exception;
            }

            $winner = $this->repository->find_active_for_scope($scope);

            if ($winner === null) {
                throw $exception;
            }

            return ScanStartOutcome::create(ScanStartOutcome::BUSY_EXISTING, $winner);
        }

        return ScanStartOutcome::create(ScanStartOutcome::CREATED, $run);
    }
}
