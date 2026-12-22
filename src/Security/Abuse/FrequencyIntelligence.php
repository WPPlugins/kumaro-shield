<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

use Kumaro\Shield\Security\Event\Persistence\PersistenceException;
use Kumaro\Shield\Security\Firewall\RouteClass;

/**
 * Unwired frequency-intelligence orchestration (M7.4).
 *
 * Bridges the pure assessment layer and the M7.3 store
 * WITHOUT touching WordPress: no hooks, no bootstrap, no
 * globals. Construction takes the store, table scope, and
 * TTL policy explicitly; every call takes the actor key (or
 * null), route/authentication context, and the current
 * timestamp as plain arguments.
 *
 * Per call the store budget is exactly four operations:
 * burst increment, behavior increment, burst snapshot,
 * behavior snapshot. No reputation reads, no history scan,
 * no global counts, no cross-actor comparison. Reputation
 * windows are deliberately untouched (§13: hourly context
 * answers "sustained?", daily history is M7.7's job).
 *
 * Fail-open throughout: unknown actors perform ZERO store
 * calls and yield an empty result; store failure, cap
 * refusal (missing row after increment), saturation, and
 * skew all degrade to INSUFFICIENT_EVIDENCE or
 * reduced-confidence bands — never upward, never signals
 * from missing evidence. This class emits no events and
 * decides nothing enforceable: it returns assessments and
 * bounded signals for future runtime use.
 */
final class FrequencyIntelligence
{
    /**
     * @var AbuseStateStore
     */
    private $store;

    /**
     * @var int TTL seconds for burst rows.
     */
    private $burst_ttl;

    /**
     * @var int TTL seconds for behavior rows.
     */
    private $behavior_ttl;

    /**
     * @throws \InvalidArgumentException On non-positive TTLs.
     */
    public function __construct(AbuseStateStore $store, int $burst_ttl, int $behavior_ttl)
    {
        if ($burst_ttl < 1 || $behavior_ttl < 1) {
            throw new \InvalidArgumentException('Frequency intelligence TTLs must be positive.');
        }

        $this->store         = $store;
        $this->burst_ttl     = $burst_ttl;
        $this->behavior_ttl  = $behavior_ttl;
    }

    /**
     * Observe one request's frequency footprint and assess it.
     *
     * @param ActorKey|null $actor Null for unknown actors: no
     *     state exists, so the result is empty by construction.
     * @param mixed $route_family Untrusted candidate; coerced.
     * @return array{burst:FrequencyAssessment,behavior:FrequencyAssessment,combined:FrequencyAssessment,signals:array<int,AbuseSignal>}
     * @throws \InvalidArgumentException On out-of-contract input.
     */
    public function observe(
        ?ActorKey $actor,
        $route_family,
        bool $authenticated,
        bool $privileged,
        int $now
    ): array {
        $route = RouteClass::coerce($route_family);

        AbuseWindow::assert_sane_timestamp($now);

        if ($actor === null) {
            return $this->empty_result();
        }

        try {
            $burst_bucket    = AbuseWindow::bucket_id($now, AbuseWindow::BURST);
            $behavior_bucket = AbuseWindow::bucket_id($now, AbuseWindow::BEHAVIOR);

            $this->store->increment($actor, AbuseWindow::BURST, $burst_bucket, AbuseSignalCode::REQUEST_FREQUENCY, 1, $now, $this->burst_ttl);
            $this->store->increment($actor, AbuseWindow::BEHAVIOR, $behavior_bucket, AbuseSignalCode::REQUEST_FREQUENCY, 1, $now, $this->behavior_ttl);

            $burst_snapshot    = $this->store->snapshot($actor, AbuseWindow::BURST, $burst_bucket, $now);
            $behavior_snapshot = $this->store->snapshot($actor, AbuseWindow::BEHAVIOR, $behavior_bucket, $now);
        } catch (PersistenceException $degraded) {
            return $this->degraded_result();
        }

        $burst_assessment = $burst_snapshot === null
            ? $this->insufficient(AbuseWindow::BURST)
            : $this->assess_snapshot($burst_snapshot, AbuseWindow::BURST, $now, $route, $authenticated, $privileged);

        $behavior_assessment = $behavior_snapshot === null
            ? $this->insufficient(AbuseWindow::BEHAVIOR)
            : $this->assess_snapshot($behavior_snapshot, AbuseWindow::BEHAVIOR, $now, $route, $authenticated, $privileged);

        $combined = FrequencyCorroboration::combine($burst_assessment, $behavior_snapshot === null ? null : $behavior_assessment);

        $signals = array_merge(
            FrequencySignalBuilder::from_assessment($burst_assessment, $now),
            FrequencySignalBuilder::from_assessment($behavior_assessment, $now)
        );

        return [
            'burst'    => $burst_assessment,
            'behavior' => $behavior_assessment,
            'combined' => $combined,
            'signals'  => $signals,
        ];
    }

    /**
     * @return array{burst:FrequencyAssessment,behavior:FrequencyAssessment,combined:FrequencyAssessment,signals:array<int,AbuseSignal>}
     */
    private function empty_result(): array
    {
        $burst    = $this->insufficient(AbuseWindow::BURST);
        $behavior = $this->insufficient(AbuseWindow::BEHAVIOR);

        return [
            'burst'    => $burst,
            'behavior' => $behavior,
            'combined' => FrequencyCorroboration::combine($burst, $behavior),
            'signals'  => [],
        ];
    }

    /**
     * @return array{burst:FrequencyAssessment,behavior:FrequencyAssessment,combined:FrequencyAssessment,signals:array<int,AbuseSignal>}
     */
    private function degraded_result(): array
    {
        return $this->empty_result();
    }

    private function insufficient(string $window): FrequencyAssessment
    {
        return FrequencyAssessment::create(
            FrequencyAssessment::INSUFFICIENT_EVIDENCE,
            $window,
            0,
            null,
            FrequencyAssessment::CONFIDENCE_LOW,
            [AbuseSignalReason::PARTIAL_WINDOW]
        );
    }

    private function assess_snapshot(
        AbuseStateSnapshot $snapshot,
        string $window,
        int $now,
        string $route,
        bool $authenticated,
        bool $privileged
    ): FrequencyAssessment {
        $duration = AbuseWindow::duration($window);
        $elapsed  = $now - AbuseWindow::bucket_start($snapshot->bucket_id(), $window);

        if ($elapsed < 0) {
            $elapsed = 0;
        }

        if ($elapsed > $duration) {
            $elapsed = $duration;
        }

        $count     = $snapshot->counter_value(AbuseSignalCode::REQUEST_FREQUENCY);
        $saturated = $count >= AbuseCounter::MAX_VALUE;

        $observation = FrequencyObservation::create(
            $window,
            $snapshot->bucket_id(),
            $count,
            $elapsed,
            $route,
            $authenticated,
            $privileged,
            $saturated,
            false,
            $snapshot->actor_key()
        );

        return FrequencyAssessor::assess($observation);
    }
}
