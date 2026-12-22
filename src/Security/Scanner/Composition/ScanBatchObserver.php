<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Composition;

use Kumaro\Shield\Security\Findings\FindingCoverage;
use Kumaro\Shield\Security\Findings\FindingService;
use Kumaro\Shield\Security\Findings\FindingSourceType;
use Kumaro\Shield\Security\Scanner\Run\Clock;
use Kumaro\Shield\Security\Scanner\Run\ScanBatchResult;
use Kumaro\Shield\Security\Scanner\Run\ScanProgressSnapshot;
use Kumaro\Shield\Security\Scanner\Run\ScanRunRepository;
use Kumaro\Shield\Security\Scanner\Run\ScanRunStatus;
use Kumaro\Shield\Security\Scanner\Run\ScanScope;
use Kumaro\Shield\Security\ScanScheduling\WordPressScanProgressStore;

/**
 * Post-batch scan observer (WP1-A progress + completion hygiene).
 *
 * Runs after every executed batch through the continuation
 * service's observer seam: persists the latest progress
 * snapshot (run counters plus the batch evaluation report)
 * and, on COMPLETED runs only, resolves by absence the
 * findings no longer observed. PARTIAL runs never resolve —
 * incomplete coverage can never authorize resolution.
 *
 * One evidence family's hygiene failure never skips the
 * others; a vanished run (direct database deletion) ends the
 * observation quietly. Unexpected throws propagate to the
 * continuation service, which contains them without touching
 * the already-durable batch outcome.
 */
final class ScanBatchObserver
{
    /**
     * @var ScanRunRepository
     */
    private $runs;

    /**
     * @var FindingService
     */
    private $findings;

    /**
     * @var WordPressScanProgressStore
     */
    private $store;

    /**
     * @var ScanCompositionRoot
     */
    private $composition;

    /**
     * @var Clock
     */
    private $clock;

    public function __construct(
        ScanRunRepository $runs,
        FindingService $findings,
        WordPressScanProgressStore $store,
        ScanCompositionRoot $composition,
        Clock $clock
    ) {
        $this->runs        = $runs;
        $this->findings    = $findings;
        $this->store       = $store;
        $this->composition = $composition;
        $this->clock       = $clock;
    }

    public function __invoke(string $run_id, ScanBatchResult $result): void
    {
        $run = $this->runs->get($run_id);

        if ($run === null) {
            return;
        }

        $report = $this->composition->last_report();

        if ($report === null) {
            $report = ScanEvaluationReport::empty('not_evaluated');
        }

        $this->store->write(
            ScanProgressSnapshot::create(
                $run_id,
                $result->run_status(),
                $run->entries(),
                $run->directories(),
                $run->batch_count(),
                $result->failure_code(),
                $result->limit_reason(),
                $report->to_array(),
                $this->clock->now()
            )
        );

        if ($result->run_status() !== ScanRunStatus::COMPLETED) {
            return;
        }

        $coverage = $this->completion_coverage($run->scope());

        if ($coverage === null) {
            error_log('Kumaro Shield: scan completion hygiene skipped; run scope unreadable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); completion-hygiene trouble never corrupts run state and must stay visible.

            return;
        }

        list($scope, $target) = $coverage;

        $source_types = [
            FindingSourceType::CORE_INTEGRITY,
            FindingSourceType::COMPONENT_INTEGRITY,
            FindingSourceType::PLACEMENT,
            FindingSourceType::SIGNATURE,
            FindingSourceType::HEURISTIC,
        ];

        foreach ($source_types as $source_type) {
            try {
                $this->findings->resolve_absent(
                    $source_type,
                    $run_id,
                    FindingCoverage::completed($source_type, $scope, $target)
                );
            } catch (\Throwable $exception) {
                error_log('Kumaro Shield: scan completion hygiene failed for one evidence family.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); completion-hygiene trouble never corrupts run state and must stay visible.
            }
        }
    }

    /**
     * Map a run scope to finding-coverage coordinates, or null
     * when the scope cannot authorize resolution (fail closed).
     *
     * @return array{0:string,1:string}|null
     */
    private function completion_coverage(ScanScope $scope): ?array
    {
        if ($scope->type() === ScanScope::TYPE_FULL) {
            return [FindingCoverage::SCOPE_FULL, 'full'];
        }

        if ($scope->type() === ScanScope::TYPE_ZONE) {
            $zone = $scope->zone_name();

            if (!is_string($zone) || $zone === '') {
                return null;
            }

            return [FindingCoverage::SCOPE_ZONE, $zone];
        }

        return null;
    }
}
