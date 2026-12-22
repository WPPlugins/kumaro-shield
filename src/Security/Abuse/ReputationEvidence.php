<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Immutable bounded reputation evidence (M7.7).
 *
 * Everything the reputation update and risk combination
 * may read, and nothing else: one corroborated M7.4
 * frequency assessment (consumed, never recomputed), one
 * STRUCTURAL M7.5 probing assessment (consumed, never
 * recomputed), one M7.2 observation (auth/privilege flags
 * plus bounded M3/M6 summaries), one server-side trust
 * marker, two completeness flags, and the evidence
 * window identity (time + burst bucket).
 *
 * Double-counting refusal, by construction:
 * - Signals are unrepresentable here (no signal
 *   parameter exists): a signal restates its assessment,
 *   so accepting both would count one fact twice.
 * - The M7.6 classification is unrepresentable here (no
 *   classification parameter exists): its families ARE
 *   these assessments plus these summaries, so it adds
 *   zero independent evidence. Its contextual needs are
 *   met directly by the trust marker and observation.
 * - Frequency-boosted probing is REJECTED at
 *   construction: the boost folds M7.4 pace into M7.5
 *   structure, and reputation already reads pace
 *   through the frequency assessment. Callers must pass
 *   the structural combination (built without frequency
 *   inputs); the boosted flag exists precisely so this
 *   guard can tell them apart.
 *
 * Structurally incapable of carrying raw paths, values,
 * bodies, cookies, credentials, tokens, software
 * strings, addresses, or payloads: assessments and
 * observations already exclude them.
 */
final class ReputationEvidence
{
    /**
     * @var FrequencyAssessment|null
     */
    private $frequency;

    /**
     * @var ProbingAssessment|null Structural only (never boosted).
     */
    private $probing;

    /**
     * @var AbuseObservation
     */
    private $observation;

    /**
     * @var ExpectedAutomation
     */
    private $trust;

    /**
     * @var bool Inputs degraded (underlying store failure,
     *     cap refusal, or saturation upstream).
     */
    private $degraded;

    /**
     * @var bool Underlying counters saturated: magnitudes
     *     exact-unknown, precision reduced, never authority.
     */
    private $saturated;

    private function __construct(
        ?FrequencyAssessment $frequency,
        ?ProbingAssessment $probing,
        AbuseObservation $observation,
        ExpectedAutomation $trust,
        bool $degraded,
        bool $saturated
    ) {
        $this->frequency   = $frequency;
        $this->observation = $observation;
        $this->trust       = $trust;
        $this->probing     = $probing;
        $this->degraded    = $degraded;
        $this->saturated   = $saturated;
    }

    /**
     * @throws \InvalidArgumentException On frequency-boosted
     *     probing (independence guard).
     */
    public static function from_parts(
        ?FrequencyAssessment $frequency,
        ?ProbingAssessment $probing,
        AbuseObservation $observation,
        ?ExpectedAutomation $trust = null,
        bool $degraded = false,
        bool $saturated = false
    ): self {
        if ($probing !== null && $probing->is_frequency_boosted()) {
            throw new \InvalidArgumentException('Reputation evidence requires structural probing without frequency boost.');
        }

        return new self(
            $frequency,
            $probing,
            $observation,
            $trust === null ? ExpectedAutomation::none() : $trust,
            $degraded,
            $saturated
        );
    }

    public function frequency(): ?FrequencyAssessment
    {
        return $this->frequency;
    }

    public function probing(): ?ProbingAssessment
    {
        return $this->probing;
    }

    public function observation(): AbuseObservation
    {
        return $this->observation;
    }

    public function trust(): ExpectedAutomation
    {
        return $this->trust;
    }

    public function is_degraded(): bool
    {
        return $this->degraded;
    }

    public function is_saturated(): bool
    {
        return $this->saturated;
    }

    /**
     * Evidence time: the observation timestamp (request
     * time), never the wall clock. Lets late or replayed
     * evidence be recognized as stale by value.
     */
    public function evidence_time(): int
    {
        return $this->observation->timestamp();
    }

    /**
     * Bounded window identity: the burst bucket of the
     * observation. Two applications with the same token
     * are the same evidence window (replay), never fresh
     * reinforcement. No event IDs are stored, ever.
     */
    public function evidence_token(): int
    {
        return AbuseWindow::bucket_id($this->observation->timestamp(), AbuseWindow::BURST);
    }

    /**
     * Strongest current assessment rank (0..4) across the
     * frequency and probing inputs; 0 when both absent.
     * Drives the NAT weak-evidence guard.
     */
    public function max_rank(): int
    {
        $max = 0;

        if ($this->frequency !== null && $this->frequency->rank() > $max) {
            $max = $this->frequency->rank();
        }

        if ($this->probing !== null && $this->probing->rank() > $max) {
            $max = $this->probing->rank();
        }

        return $max;
    }

    /**
     * Bounded safe metadata: bands, flags, trust kind,
     * window identity. No payload exists to leak.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'frequency'     => $this->frequency === null ? null : $this->frequency->describe(),
            'probing'       => $this->probing === null ? null : $this->probing->describe(),
            'observation'   => $this->observation->describe(),
            'trust'         => $this->trust->kind(),
            'degraded'      => $this->degraded,
            'saturated'     => $this->saturated,
            'evidence_time' => $this->evidence_time(),
            'evidence_token' => $this->evidence_token(),
        ];
    }
}
