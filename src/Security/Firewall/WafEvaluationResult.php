<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Bounded deterministic evaluation result (M6.3 foundation).
 *
 * What the evaluator found — and explicitly what it did not
 * claim. There is deliberately no verdict, no action, no
 * malicious/clean field: OBSERVATION != FINAL_VERDICT is a
 * missing capability, not an unset flag, so no future reader
 * can mistake "no observations" for "proven clean". Over-limit
 * and over-budget input is incomplete, never malicious; rule
 * failures are counted with bounded rule IDs, never hidden.
 * describe() serializes identifiers, codes, counts, and flags
 * only — secret-free by construction, like every layer below.
 */
final class WafEvaluationResult
{
    /**
     * @var string
     */
    private $request_id;

    /**
     * @var array<int,WafObservation>
     */
    private $observations;

    /**
     * @var bool
     */
    private $truncated;

    /**
     * @var bool
     */
    private $inspection_complete;

    /**
     * @var array<int,string>
     */
    private $incomplete_reasons;

    /**
     * @var int
     */
    private $rules_evaluated;

    /**
     * @var int
     */
    private $failed_count;

    /**
     * @var array<int,string>
     */
    private $failed_rule_ids;

    /**
     * @param array<int,WafObservation> $observations
     * @param array<int,string> $incomplete_reasons
     * @param array<int,string> $failed_rule_ids
     */
    public function __construct(
        string $request_id,
        array $observations,
        bool $truncated,
        bool $inspection_complete,
        array $incomplete_reasons,
        int $rules_evaluated,
        int $failed_count,
        array $failed_rule_ids
    ) {
        $this->request_id         = $request_id;
        $this->observations       = array_values($observations);
        $this->truncated          = $truncated;
        $this->inspection_complete = $inspection_complete;
        $this->incomplete_reasons = array_values($incomplete_reasons);
        $this->rules_evaluated    = $rules_evaluated < 0 ? 0 : $rules_evaluated;
        $this->failed_count       = $failed_count < 0 ? 0 : $failed_count;
        $this->failed_rule_ids    = array_values($failed_rule_ids);
    }

    public function request_id(): string
    {
        return $this->request_id;
    }

    /**
     * @return array<int,WafObservation>
     */
    public function observations(): array
    {
        return $this->observations;
    }

    public function observation_count(): int
    {
        return count($this->observations);
    }

    public function truncated(): bool
    {
        return $this->truncated;
    }

    public function inspection_complete(): bool
    {
        return $this->inspection_complete;
    }

    /**
     * @return array<int,string>
     */
    public function incomplete_reasons(): array
    {
        return $this->incomplete_reasons;
    }

    public function rules_evaluated(): int
    {
        return $this->rules_evaluated;
    }

    public function failed_count(): int
    {
        return $this->failed_count;
    }

    /**
     * @return array<int,string>
     */
    public function failed_rule_ids(): array
    {
        return $this->failed_rule_ids;
    }

    /**
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        $observations = [];

        foreach ($this->observations as $observation) {
            $observations[] = $observation->describe();
        }

        return [
            'request_id'         => $this->request_id,
            'observation_count'  => count($observations),
            'observations'       => $observations,
            'truncated'          => $this->truncated,
            'inspection_complete' => $this->inspection_complete,
            'incomplete_reasons' => $this->incomplete_reasons,
            'rules_evaluated'    => $this->rules_evaluated,
            'failed_count'       => $this->failed_count,
            'failed_rule_ids'    => $this->failed_rule_ids,
        ];
    }
}
