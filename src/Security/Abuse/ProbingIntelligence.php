<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

use Kumaro\Shield\Security\Event\Persistence\PersistenceException;
use Kumaro\Shield\Security\Firewall\RouteClass;

/**
 * Unwired probing-intelligence orchestration (M7.5).
 *
 * Bridges pure probing assessment and the M7.3 store without
 * touching WordPress: no hooks, no bootstrap, no globals.
 * The ROUTE_DIVERSITY counter holds the family-presence
 * bitmap (ProbingDiversity encoding) and is therefore
 * written ONLY through compare-and-swap here — never
 * through saturating increments, which would corrupt bit
 * semantics. A failed CAS retries at most once after a
 * re-read; afterwards assessment proceeds on the stale
 * bitmap (which can only undercount diversity — the safe
 * direction).
 *
 * Per-call store budget: up to four increments (frequency
 * always, missing/error when the outcome calls for them),
 * two snapshots, two bitmap CAS operations, and on CAS
 * contention at most one re-read plus one retry CAS per
 * window — twelve operations worst case, four to eight
 * typical. No reputation reads, no history scans, no global
 * counts, no cross-actor comparison, no events.
 *
 * Fail-open throughout: unknown actors perform zero store
 * calls; store failure, cap refusal, saturation, and skew
 * degrade to INSUFFICIENT_EVIDENCE or reduced-confidence
 * bands with no signals from missing evidence.
 */
final class ProbingIntelligence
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
            throw new \InvalidArgumentException('Probing intelligence TTLs must be positive.');
        }

        $this->store         = $store;
        $this->burst_ttl     = $burst_ttl;
        $this->behavior_ttl  = $behavior_ttl;
    }

    /**
     * Observe one request's structural outcome and assess it.
     *
     * @param ActorKey|null $actor Null for unknown actors: no
     *     state exists, so the result is empty by construction.
     * @param mixed $route_family Untrusted candidate; coerced.
     * @param mixed $outcome Closed outcome class.
     * @param FrequencyAssessment|null $burst_frequency Optional
     *     M7.4 burst assessment (consumed, never recomputed).
     * @param FrequencyAssessment|null $behavior_frequency Optional
     *     M7.4 behavior assessment (consumed, never recomputed).
     * @return array{burst:ProbingAssessment,behavior:ProbingAssessment,combined:ProbingAssessment,signals:array<int,AbuseSignal>}
     * @throws \InvalidArgumentException On out-of-contract input.
     */
    public function observe(
        ?ActorKey $actor,
        $route_family,
        $outcome,
        bool $authenticated,
        bool $privileged,
        int $now,
        ?FrequencyAssessment $burst_frequency = null,
        ?FrequencyAssessment $behavior_frequency = null
    ): array {
        $route = RouteClass::coerce($route_family);

        if (!is_string($outcome) || !OutcomeClass::is_valid($outcome)) {
            throw new \InvalidArgumentException('Probing observation outcome is not recognized.');
        }

        AbuseWindow::assert_sane_timestamp($now);

        if ($actor === null) {
            return $this->empty_result();
        }

        try {
            $burst_bucket    = AbuseWindow::bucket_id($now, AbuseWindow::BURST);
            $behavior_bucket = AbuseWindow::bucket_id($now, AbuseWindow::BEHAVIOR);

            $this->increment_window($actor, AbuseWindow::BURST, $burst_bucket, $outcome, $now, $this->burst_ttl);
            $this->increment_window($actor, AbuseWindow::BEHAVIOR, $behavior_bucket, $outcome, $now, $this->behavior_ttl);

            $burst_snapshot    = $this->store->snapshot($actor, AbuseWindow::BURST, $burst_bucket, $now);
            $behavior_snapshot = $this->store->snapshot($actor, AbuseWindow::BEHAVIOR, $behavior_bucket, $now);
        } catch (PersistenceException $degraded) {
            return $this->empty_result();
        }

        $burst_assessment = $burst_snapshot === null
            ? $this->insufficient(AbuseWindow::BURST)
            : $this->assess_snapshot($burst_snapshot, AbuseWindow::BURST, $now, $route, $authenticated, $privileged);

        $behavior_assessment = $behavior_snapshot === null
            ? $this->insufficient(AbuseWindow::BEHAVIOR)
            : $this->assess_snapshot($behavior_snapshot, AbuseWindow::BEHAVIOR, $now, $route, $authenticated, $privileged);

        // Family merge runs AFTER assessment on purpose: the
        // current request's outcome counts are assessed
        // immediately, while a first-seen family bit lands for
        // the next request. Diversity therefore lags by at most
        // one request — a conservative undercount, never an
        // overstatement. Merge failures degrade silently into
        // the same undercount.
        try {
            if ($burst_snapshot !== null) {
                $this->merge_family($burst_snapshot, $route, $now);
            }

            if ($behavior_snapshot !== null) {
                $this->merge_family($behavior_snapshot, $route, $now);
            }
        } catch (PersistenceException $degraded) {
            unset($degraded);
        }

        $combined = ProbingCorroboration::combine(
            $burst_assessment,
            $behavior_snapshot === null ? null : $behavior_assessment,
            $burst_frequency,
            $behavior_frequency
        );

        $signals = array_merge(
            ProbingSignalBuilder::from_assessment($burst_assessment, $now),
            ProbingSignalBuilder::from_assessment($behavior_assessment, $now)
        );

        return [
            'burst'    => $burst_assessment,
            'behavior' => $behavior_assessment,
            'combined' => $combined,
            'signals'  => $signals,
        ];
    }

    /**
     * @throws PersistenceException On infrastructure failure.
     */
    private function increment_window(
        ActorKey $actor,
        string $window,
        int $bucket,
        string $outcome,
        int $now,
        int $ttl
    ): void {
        $this->store->increment($actor, $window, $bucket, AbuseSignalCode::REQUEST_FREQUENCY, 1, $now, $ttl);

        if ($outcome === OutcomeClass::MISSING) {
            $this->store->increment($actor, $window, $bucket, AbuseSignalCode::MISSING_RESOURCE_PROBING, 1, $now, $ttl);
        }

        if ($outcome === OutcomeClass::CLIENT_ERROR
            || $outcome === OutcomeClass::SERVER_ERROR
            || $outcome === OutcomeClass::AUTH_REQUIRED
            || $outcome === OutcomeClass::ACCESS_DENIED) {
            $this->store->increment($actor, $window, $bucket, AbuseSignalCode::ERROR_FREQUENCY, 1, $now, $ttl);
        }
    }

    /**
     * Merge one family bit into the window bitmap, starting from
     * the already-read snapshot: single CAS, with at most one
     * re-read retry on contention. Auth outcomes count as
     * structural errors here by shape, never as
     * authentication-abuse judgments — M3 event consumption
     * stays M7.7's job.
     *
     * @throws PersistenceException On infrastructure failure.
     */
    private function merge_family(AbuseStateSnapshot $snapshot, string $route, int $now): void
    {
        $current = $snapshot->counter_value(AbuseSignalCode::ROUTE_DIVERSITY);

        if (!ProbingDiversity::is_valid_bitmap($current)) {
            return;
        }

        $merged = ProbingDiversity::add_family($current, $route);

        if ($merged === $current) {
            return;
        }

        if ($this->write_bitmap($snapshot, $merged)) {
            return;
        }

        $fresh = $this->store->snapshot(
            $snapshot->actor_key(),
            $snapshot->window(),
            $snapshot->bucket_id(),
            $now
        );

        if ($fresh === null) {
            return;
        }

        $retry_from = $fresh->counter_value(AbuseSignalCode::ROUTE_DIVERSITY);

        if (!ProbingDiversity::is_valid_bitmap($retry_from)) {
            return;
        }

        $retry_merged = ProbingDiversity::add_family($retry_from, $route);

        if ($retry_merged !== $retry_from) {
            $this->write_bitmap($fresh, $retry_merged);
        }
    }

    /**
     * @throws PersistenceException On infrastructure failure.
     */
    private function write_bitmap(AbuseStateSnapshot $snapshot, int $merged): bool
    {
        $counters = $snapshot->counters();
        $counters[AbuseSignalCode::ROUTE_DIVERSITY] = $merged;

        $updated = AbuseStateSnapshot::create(
            $snapshot->actor_key(),
            $snapshot->window(),
            $snapshot->bucket_id(),
            $counters,
            $snapshot->first_seen(),
            $snapshot->last_seen(),
            $snapshot->expiry(),
            $snapshot->revision() + 1
        );

        return $this->store->compare_and_swap($snapshot, $updated);
    }

    /**
     * @return array{burst:ProbingAssessment,behavior:ProbingAssessment,combined:ProbingAssessment,signals:array<int,AbuseSignal>}
     */
    private function empty_result(): array
    {
        $burst    = $this->insufficient(AbuseWindow::BURST);
        $behavior = $this->insufficient(AbuseWindow::BEHAVIOR);

        return [
            'burst'    => $burst,
            'behavior' => $behavior,
            'combined' => ProbingCorroboration::combine($burst, $behavior),
            'signals'  => [],
        ];
    }

    private function insufficient(string $window): ProbingAssessment
    {
        return ProbingAssessment::create(
            ProbingAssessment::INSUFFICIENT_EVIDENCE,
            $window,
            0,
            0,
            0,
            ProbingAssessment::CONFIDENCE_LOW,
            [AbuseSignalReason::DEGRADED_STATE]
        );
    }

    private function assess_snapshot(
        AbuseStateSnapshot $snapshot,
        string $window,
        int $now,
        string $route,
        bool $authenticated,
        bool $privileged
    ): ProbingAssessment {
        $duration = AbuseWindow::duration($window);
        $elapsed  = $now - AbuseWindow::bucket_start($snapshot->bucket_id(), $window);

        if ($elapsed < 0) {
            $elapsed = 0;
        }

        if ($elapsed > $duration) {
            $elapsed = $duration;
        }

        $total     = $snapshot->counter_value(AbuseSignalCode::REQUEST_FREQUENCY);
        $missing   = $snapshot->counter_value(AbuseSignalCode::MISSING_RESOURCE_PROBING);
        $errors    = $snapshot->counter_value(AbuseSignalCode::ERROR_FREQUENCY);
        $bitmap    = $snapshot->counter_value(AbuseSignalCode::ROUTE_DIVERSITY);
        $saturated = $total >= AbuseCounter::MAX_VALUE
            || $missing >= AbuseCounter::MAX_VALUE
            || $errors >= AbuseCounter::MAX_VALUE;

        $observation = ProbingObservation::create(
            $window,
            $snapshot->bucket_id(),
            $total,
            $missing,
            $errors,
            ProbingDiversity::is_valid_bitmap($bitmap) ? $bitmap : 0,
            $elapsed,
            $route,
            $authenticated,
            $privileged,
            $saturated,
            false,
            $snapshot->actor_key()
        );

        return ProbingAssessor::assess($observation);
    }
}
