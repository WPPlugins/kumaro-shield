<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

use Kumaro\Shield\Authorization\Authorization;
use Kumaro\Shield\Security\Event\Persistence\PersistenceException;
use Kumaro\Shield\Security\Scanner\Run\Clock;

/**
 * Finding review service (M5.9 foundation).
 *
 * The single entry point for finding lifecycle operations:
 * recording normalized observations (explicit orchestration
 * calls only — no automatic scans, no boot reads, no cron),
 * administrator acknowledgement (capability-gated, reason
 * required, audited best-effort), and system resolution by
 * completed-scan absence (coverage-guarded, audited by
 * summary). The service owns no SQL and no HTTP: it
 * orchestrates the repository port, the authorization seam,
 * the clock, and the audit recorder.
 *
 * Authorization order: capability first, then validation, then
 * durable write, then audit. A denied actor learns nothing
 * about the finding (the capability check precedes the read).
 */
final class FindingService
{
    /**
     * @var FindingRepository
     */
    private $repository;

    /**
     * @var Authorization
     */
    private $authorization;

    /**
     * @var Clock
     */
    private $clock;

    /**
     * @var FindingRecorder
     */
    private $recorder;

    /**
     * @var FindingAuditRecorder|null
     */
    private $audit;

    /**
     * @param mixed $adapters Null selects the five v1 source adapters.
     * @throws \InvalidArgumentException On malformed adapters.
     */
    public function __construct(
        FindingRepository $repository,
        Authorization $authorization,
        Clock $clock,
        $adapters = null,
        ?FindingAuditRecorder $audit = null
    ) {
        $selected = $adapters;

        if ($selected === null) {
            $selected = [
                new CoreIntegrityFindingAdapter(),
                new ComponentIntegrityFindingAdapter(),
                new PlacementFindingAdapter(),
                new SignatureFindingAdapter(),
                new HeuristicFindingAdapter(),
            ];
        }

        if (!is_array($selected)) {
            throw new \InvalidArgumentException('Finding service adapters must be a list or null.');
        }

        $this->repository    = $repository;
        $this->authorization = $authorization;
        $this->clock         = $clock;
        $this->recorder      = new FindingRecorder($repository, $selected);
        $this->audit         = $audit;
    }

    /**
     * Record one scanner observation for a scan run. Returns the
     * durable finding, or null when the observation carries no
     * reviewable evidence (e.g. MATCHED integrity outcomes).
     *
     * @param mixed $observation One scanner observation object.
     * @throws PersistenceException When the write fails.
     * @throws \InvalidArgumentException On bad run IDs.
     */
    public function record_observation($observation, FindingEvidenceContext $context, string $run_id): ?Finding
    {
        return $this->recorder->record($observation, $context, $run_id, $this->clock->now());
    }

    /**
     * Acknowledge a finding: the current actor has reviewed it.
     * Requires the management capability (manage_options via the
     * Authorization seam) and a short reason (1-500 chars).
     * Re-acknowledging is idempotent. Audit is best-effort: a
     * dispatch failure degrades the flag, never the finding.
     *
     * @throws FindingAuthorizationException When the actor may not review.
     * @throws FindingTransitionException On illegal transitions.
     * @throws PersistenceException When the write fails.
     */
    public function acknowledge(int $id, int $user_id, string $reason): FindingAcknowledgement
    {
        if (!$this->authorization->can_manage()) {
            throw new FindingAuthorizationException('Finding review requires management capability.');
        }

        $finding = $this->repository->acknowledge($id, $user_id, $reason, $this->clock->now());

        return FindingAcknowledgement::create($finding, $this->audit_acknowledged($finding));
    }

    /**
     * Resolve findings of one source type absent from a
     * completed run. System transition only (no actor, no
     * capability — completion coverage is the authority).
     * Emits one audit summary when rows actually resolved.
     *
     * @throws PersistenceException When the write fails.
     * @throws \InvalidArgumentException On incomplete coverage.
     */
    public function resolve_absent(
        string $source_type,
        string $completed_run_id,
        FindingCoverage $coverage
    ): int {
        $resolved = $this->repository->resolve_absent(
            $source_type,
            $completed_run_id,
            $coverage,
            $this->clock->now()
        );

        if ($resolved > 0 && $this->audit !== null) {
            try {
                $this->audit->record_resolved_summary($source_type, $resolved, $coverage->scope());
            } catch (\Throwable $e) {
                // Audit degradation never rolls back resolution.
            }
        }

        return $resolved;
    }

    public function find_by_id(int $id): ?Finding
    {
        return $this->repository->find_by_id($id);
    }

    public function find_by_fingerprint(string $fingerprint): ?Finding
    {
        return $this->repository->find_by_fingerprint($fingerprint);
    }

    public function list(FindingQuery $query): FindingPage
    {
        return $this->repository->list($query);
    }

    private function audit_acknowledged(Finding $finding): bool
    {
        if ($this->audit === null) {
            return false;
        }

        try {
            $this->audit->record_acknowledged($finding);

            return true;
        } catch (\Throwable $e) {
            return false;
        }
    }
}
