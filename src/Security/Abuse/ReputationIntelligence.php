<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

use Kumaro\Shield\Security\Event\Persistence\PersistenceException;

/**
 * Unwired reputation/risk-intelligence orchestration (M7.7).
 *
 * Bridges the pure reputation layer and the M7.3 store
 * WITHOUT touching WordPress: no hooks, no bootstrap, no
 * globals, no events. Construction takes the store and
 * TTL policy explicitly; every call takes the actor key
 * (or null), already-computed M7.4/M7.5 assessments
 * (consumed, never recomputed — a second model of either
 * would drift), the observation, the server-side trust
 * marker, and the current timestamp as plain arguments.
 *
 * Store budget (bounded, no history scan, no global
 * reads, no cross-actor comparison):
 * - unknown actors: ZERO store calls (no shared unknown
 *   reputation exists, by construction).
 * - quiet / replayed / stale evidence: exactly ONE
 *   snapshot read, zero writes.
 * - reinforcing update: read + single CAS (2 ops).
 * - first reinforcement (row absent): read + create
 *   (zero-amount increment) + read + CAS (4 ops plus
 *   the store's own bounded cap-enforcement prune and
 *   live count: 6 statements measured).
 * - CAS contention: at most ONE re-read plus ONE retry
 *   CAS (+2 ops, worst case 8 statements on the create
 *   path, 4 on the update path). Afterwards the latest
 *   latest view is reported without further writes —
 *   one window of evidence may be dropped under
 *   contention (a bounded undercount, the safe
 *   direction), never duplicated.
 *
 * Fail-open throughout: store failure and cap refusal
 * (missing row after create) degrade to history-absent
 * LOW-confidence results — never upward. This class
 * emits no events, limits no rates, refuses nothing,
 * and proves nothing interactively: it returns reputation
 * and risk intelligence for future monitor-mode use.
 */
final class ReputationIntelligence
{
    /**
     * Bounded CAS retry: at most one retry after a lost
     * compare-and-swap. No uncontrolled loops.
     */
    public const MAX_CAS_RETRIES = 1;

    /**
     * @var AbuseStateStore
     */
    private $store;

    /**
     * @var int TTL seconds for reputation rows.
     */
    private $reputation_ttl;

    /**
     * @throws \InvalidArgumentException On non-positive TTLs.
     */
    public function __construct(AbuseStateStore $store, int $reputation_ttl = ReputationModel::WINDOW_SECONDS)
    {
        if ($reputation_ttl < 1) {
            throw new \InvalidArgumentException('Reputation intelligence TTL must be positive.');
        }

        $this->store          = $store;
        $this->reputation_ttl = $reputation_ttl;
    }

    /**
     * Observe one evidence window and assess reputation
     * plus risk for it.
     *
     * @param ActorKey|null $actor Null for unknown actors:
     *     no state exists, so reputation is absent and no
     *     store call happens.
     * @param FrequencyAssessment|null $frequency Corroborated
     *     M7.4 assessment (consumed as the single frequency
     *     source).
     * @param ProbingAssessment|null $probing STRUCTURAL M7.5
     *     assessment (never the frequency-boosted form).
     * @return array{reputation:ReputationAssessment,risk:RiskAssessment,wrote:bool}
     * @throws \InvalidArgumentException On out-of-contract input.
     */
    public function observe(
        ?ActorKey $actor,
        ?FrequencyAssessment $frequency,
        ?ProbingAssessment $probing,
        AbuseObservation $observation,
        ?ExpectedAutomation $trust,
        int $now
    ): array {
        AbuseWindow::assert_sane_timestamp($now);

        $trust_value = $trust === null ? ExpectedAutomation::none() : $trust;

        if ($actor === null) {
            return $this->unknown_result($frequency, $probing, $observation, $trust_value);
        }

        $evidence = ReputationEvidence::from_parts($frequency, $probing, $observation, $trust_value);

        try {
            $bucket   = AbuseWindow::bucket_id($now, AbuseWindow::REPUTATION);
            $snapshot = $this->store->snapshot($actor, AbuseWindow::REPUTATION, $bucket, $now);
        } catch (PersistenceException $degraded) {
            return $this->degraded_result($evidence);
        }

        $previous = null;

        if ($snapshot !== null) {
            try {
                $previous = ReputationState::from_snapshot($snapshot);
            } catch (\InvalidArgumentException $corrupt) {
                return $this->degraded_result($evidence);
            }
        }

        $update = ReputationUpdater::update($previous, $evidence, $actor, $now);

        if (!$update['changed']) {
            return $this->assess_view($update, $evidence, $now, false, $previous !== null);
        }

        try {
            $persisted = $this->persist($actor, $bucket, $now, $snapshot, $update);
        } catch (PersistenceException $degraded) {
            return $this->degraded_result($evidence);
        }

        if ($persisted['wrote']) {
            return $this->assess_view($update, $evidence, $now, true, true);
        }

        $winner = $persisted['state'];

        if ($winner === null) {
            return $this->degraded_result($evidence);
        }

        $recomputed = ReputationUpdater::update($winner, $evidence, $actor, $now);

        return $this->assess_view($recomputed, $evidence, $now, false, true);
    }

    /**
     * Persist a reinforcing update: create the row when
     * absent (zero-amount increment carries no evidence),
     * then a single CAS; at most one re-read plus one
     * retry CAS on contention. A successful CAS means the
     * row holds exactly this update (the revision guard
     * rejects interleaved writes), so no confirmation
     * read follows success. On final contention loss the
     * freshest read-back state is returned so the caller
     * reports stored reality — one window of evidence may
     * be dropped under contention (a bounded undercount,
     * the safe direction), never duplicated.
     *
     * @param array{state:ReputationState,changed:bool,decayed:array<string,int>,steps:array<string,int>} $update
     * @return array{wrote:bool,state:ReputationState|null} state is the
     *     read-back winner on contention loss, null on success.
     * @throws PersistenceException On infrastructure failure.
     */
    private function persist(
        ActorKey $actor,
        int $bucket,
        int $now,
        ?AbuseStateSnapshot $snapshot,
        array $update
    ): array {
        if ($snapshot === null) {
            $this->store->increment(
                $actor,
                AbuseWindow::REPUTATION,
                $bucket,
                AbuseSignalCode::REQUEST_FREQUENCY,
                0,
                $now,
                $this->reputation_ttl
            );

            $snapshot = $this->store->snapshot($actor, AbuseWindow::REPUTATION, $bucket, $now);

            if ($snapshot === null) {
                throw new PersistenceException('Reputation row refused by store cardinality cap.');
            }
        }

        if ($this->write_state($snapshot, $update['state'], $bucket)) {
            return ['wrote' => true, 'state' => null];
        }

        $fresh = $this->store->snapshot($actor, AbuseWindow::REPUTATION, $bucket, $now);

        if ($fresh === null) {
            throw new PersistenceException('Reputation row vanished during update.');
        }

        if ($this->write_state($fresh, $update['state'], $bucket)) {
            return ['wrote' => true, 'state' => null];
        }

        return ['wrote' => false, 'state' => ReputationState::from_snapshot($fresh)];
    }

    /**
     * One CAS attempt: rebuild the expected snapshot from
     * the just-read row (same revision lineage the store
     * guards on) with the new levels stamped over it.
     */
    private function write_state(AbuseStateSnapshot $expected, ReputationState $state, int $bucket): bool
    {
        $counters = $expected->counters();
        $stamped  = $state->to_snapshot($bucket)->counters();

        foreach ($stamped as $code => $value) {
            $counters[$code] = $value;
        }

        $updated = AbuseStateSnapshot::create(
            $expected->actor_key(),
            $expected->window(),
            $expected->bucket_id(),
            $counters,
            $expected->first_seen(),
            $state->last_update(),
            $state->expiry(),
            $expected->revision() + 1
        );

        return $this->store->compare_and_swap($expected, $updated);
    }

    /**
     * @param array{state:ReputationState,changed:bool,decayed:array<string,int>,steps:array<string,int>} $update
     * @return array{reputation:ReputationAssessment,risk:RiskAssessment,wrote:bool}
     */
    private function assess_view(array $update, ReputationEvidence $evidence, int $now, bool $wrote, bool $history_present): array
    {
        /** @var ReputationState $view */
        $view = $update['state'];

        /** @var array<string,int> $decayed */
        $decayed = $update['decayed'];

        /** @var array<string,int> $steps */
        $steps = $update['steps'];

        $reputation = $history_present
            ? ReputationAssessment::from_decay($decayed, $view, $evidence, $now)
            : ReputationAssessment::absent();

        $mature = $view->last_update() - $view->first_seen() >= ReputationAssessment::MATURITY_SECONDS;

        $elapsed = $now - $view->last_update();

        if ($elapsed < 0) {
            $elapsed = 0;
        }

        // The current window folds into combined risk
        // exactly once — when it is applied. Replayed,
        // stale, skewed, or quiet evidence contributes to
        // history zero times and to risk zero times, so
        // display can never double-count what storage
        // refused to accumulate.
        $applied_steps = $update['changed'] ? $steps : $this->zero_levels();

        $risk = RiskAssessment::assess($decayed, $applied_steps, $evidence, $elapsed, $history_present, $mature);

        return ['reputation' => $reputation, 'risk' => $risk, 'wrote' => $wrote];
    }

    /**
     * @return array{reputation:ReputationAssessment,risk:RiskAssessment,wrote:bool}
     */
    private function unknown_result(
        ?FrequencyAssessment $frequency,
        ?ProbingAssessment $probing,
        AbuseObservation $observation,
        ExpectedAutomation $trust
    ): array {
        $evidence = ReputationEvidence::from_parts($frequency, $probing, $observation, $trust);

        $steps = ReputationModel::current_steps($frequency, $probing, $observation, $trust);

        return [
            'reputation' => ReputationAssessment::absent(),
            'risk'       => RiskAssessment::assess($this->zero_levels(), $steps, $evidence, 0, false, false),
            'wrote'      => false,
        ];
    }

    /**
     * @return array{reputation:ReputationAssessment,risk:RiskAssessment,wrote:bool}
     */
    private function degraded_result(ReputationEvidence $evidence): array
    {
        $steps = $evidence->is_degraded()
            ? $this->zero_levels()
            : ReputationModel::current_steps(
                $evidence->frequency(),
                $evidence->probing(),
                $evidence->observation(),
                $evidence->trust()
            );

        return [
            'reputation' => ReputationAssessment::absent(),
            'risk'       => RiskAssessment::degraded($steps, $evidence),
            'wrote'      => false,
        ];
    }

    /**
     * @return array<string,int>
     */
    private function zero_levels(): array
    {
        return [
            EvidenceFamily::FREQUENCY      => 0,
            EvidenceFamily::PROBING        => 0,
            EvidenceFamily::AUTHENTICATION => 0,
            EvidenceFamily::WAF            => 0,
        ];
    }
}
