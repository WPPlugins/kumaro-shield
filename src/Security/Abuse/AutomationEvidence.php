<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Immutable bounded automation evidence (M7.6).
 *
 * Everything the classifier may read, and nothing else:
 * the M7.4 frequency and M7.5 probing assessments (consumed,
 * never recomputed — a second model of either would drift),
 * one M7.2 observation (route, auth/privilege flags, bounded
 * M3/M6 summaries — validation reused, not duplicated), one
 * server-side trust marker, and two completeness flags.
 *
 * Structurally incapable of carrying raw paths, values,
 * bodies, cookies, credentials, tokens, software strings,
 * addresses, or payloads: assessments and observations
 * already exclude them, and this object adds only closed
 * tokens and booleans. There is deliberately no
 * client-software field at all — self-declared software
 * strings have zero classification authority, so they have
 * zero representation here.
 */
final class AutomationEvidence
{
    /**
     * @var FrequencyAssessment|null
     */
    private $frequency;

    /**
     * @var ProbingAssessment|null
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
     * @var bool Store-level degradation (failure, cap refusal,
     *     expiry gaps): forces INSUFFICIENT_EVIDENCE.
     */
    private $degraded;

    /**
     * @var bool Counters saturated: exact magnitudes unknown,
     *     precision reduced, never authority.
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
        $this->probing     = $probing;
        $this->observation = $observation;
        $this->trust       = $trust;
        $this->degraded    = $degraded;
        $this->saturated   = $saturated;
    }

    public static function from_parts(
        ?FrequencyAssessment $frequency,
        ?ProbingAssessment $probing,
        AbuseObservation $observation,
        ?ExpectedAutomation $trust = null,
        bool $degraded = false,
        bool $saturated = false
    ): self {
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
     * M6 summary counts as WAF corroboration only when it is
     * present AND strong (HIGH severity or HIGH confidence):
     * a lone weak observation is context, never a dimension.
     */
    public function has_strong_waf(): bool
    {
        $summary = $this->observation->m6_summary();

        if ($summary === null || !$summary['observation_present']) {
            return false;
        }

        return $summary['highest_severity'] === 'high'
            || $summary['highest_confidence'] === 'high';
    }

    /**
     * M3 summary counts as authentication corroboration only
     * when it records observed failures: one failure alone
     * still classifies nothing (§20 enforced by the table,
     * which demands company for this family).
     */
    public function has_auth_failures(): bool
    {
        $summary = $this->observation->m3_summary();

        return $summary !== null && $summary['auth_failure_observed'];
    }

    /**
     * Bounded safe metadata: bands, flags, trust kind.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'frequency'   => $this->frequency === null ? null : $this->frequency->describe(),
            'probing'     => $this->probing === null ? null : $this->probing->describe(),
            'observation' => $this->observation->describe(),
            'trust'       => $this->trust->kind(),
            'degraded'    => $this->degraded,
            'saturated'   => $this->saturated,
        ];
    }
}
