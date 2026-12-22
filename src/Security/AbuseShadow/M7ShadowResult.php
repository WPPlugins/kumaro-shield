<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseShadow;

/**
 * Immutable bounded hypothetical shadow outcome (M7.11).
 *
 * The public answer to the only question this milestone may
 * ask: "If this were an authorized candidate, would every
 * safety gate permit the hypothetical action?" It is never
 * the answer to "should this request actually be
 * restricted" — effective_action is MONITOR on every
 * instance this class can construct, without exception.
 *
 * Carries only what a future shadow harness needs:
 * would/effective actions, pass flag, bounded failed-gate
 * and reason codes, lineage, revision, duration class, and
 * mode context. No payload, no identity, no raw request
 * data exists here. Stores nothing, emits nothing, wires
 * nowhere.
 */
final class M7ShadowResult
{
    /**
     * @var string Bounded hypothetical action (MONITOR unless
     *     every gate passed).
     */
    private $would_action;

    /**
     * @var string Always MONITOR.
     */
    private $effective_action;

    /**
     * @var bool True only when every gate passed.
     */
    private $authorization_passed;

    /**
     * @var array<int,string> Bounded failed-gate codes.
     */
    private $failed_gate_codes;

    /**
     * @var array<int,string> Bounded reason codes.
     */
    private $reason_codes;

    /**
     * @var int
     */
    private $policy_version;

    /**
     * @var array<string,int>
     */
    private $model_versions;

    /**
     * @var int
     */
    private $candidate_revision;

    /**
     * @var string
     */
    private $candidate_id;

    /**
     * @var ShadowDuration
     */
    private $duration;

    /**
     * @var string Closed shadow mode context.
     */
    private $mode;

    /**
     * @param array<int,mixed> $failed_gate_codes
     * @param array<int,mixed> $reason_codes
     * @param array<string,int> $model_versions
     * @param string $would_action
     * @param string $effective_action
     * @param int $policy_version
     * @param int $candidate_revision
     * @param string $candidate_id
     * @param string $mode
     */
    private function __construct(
        string $would_action,
        string $effective_action,
        bool $authorization_passed,
        $failed_gate_codes,
        $reason_codes,
        int $policy_version,
        array $model_versions,
        int $candidate_revision,
        string $candidate_id,
        ShadowDuration $duration,
        string $mode
    ) {
        $this->would_action         = $would_action;
        $this->effective_action     = $effective_action;
        $this->authorization_passed = $authorization_passed;
        $this->failed_gate_codes    = self::clean_codes($failed_gate_codes);
        $this->reason_codes         = self::clean_reasons($reason_codes);
        $this->policy_version       = $policy_version;
        $this->model_versions       = $model_versions;
        $this->candidate_revision   = $candidate_revision;
        $this->candidate_id         = $candidate_id;
        $this->duration             = $duration;
        $this->mode                 = $mode;
    }

    /**
     * Shape a gate-level outcome into the bounded public
     * hypothetical. The effective action is forced to
     * MONITOR regardless of input: no caller can construct
     * a restrictive effective action through any path.
     *
     * @param mixed $mode Closed mode context (defaults OFF).
     * @throws \InvalidArgumentException On any out-of-contract input.
     */
    public static function from_authorization(ShadowAuthorizationResult $result, $mode = null): self
    {
        $mode_value = $mode === null ? ShadowMode::default() : ShadowMode::coerce($mode);

        if ($result->effective_action() !== ShadowAction::MONITOR) {
            throw new \InvalidArgumentException('Shadow effective action must be monitor.');
        }

        return new self(
            $result->would_action(),
            ShadowAction::MONITOR,
            $result->has_passed(),
            $result->failed_gate_codes(),
            $result->reason_codes(),
            $result->policy_version(),
            $result->model_versions(),
            $result->candidate_revision(),
            $result->candidate_id(),
            $result->duration(),
            $mode_value
        );
    }

    /**
     * @param mixed $failed_gate_codes
     * @return array<int,string>
     * @throws \InvalidArgumentException On unrecognized codes.
     */
    private static function clean_codes($failed_gate_codes): array
    {
        if (!is_array($failed_gate_codes)) {
            throw new \InvalidArgumentException('Shadow failed gates must be an array.');
        }

        $clean = [];

        foreach ($failed_gate_codes as $code) {
            if (!is_string($code) || !ShadowGate::is_valid($code)) {
                throw new \InvalidArgumentException('Shadow failed gate code is not recognized.');
            }

            if (!in_array($code, $clean, true)) {
                $clean[] = $code;
            }
        }

        $ordered = [];

        foreach (ShadowGate::all() as $gate) {
            if (in_array($gate, $clean, true)) {
                $ordered[] = $gate;
            }
        }

        return array_slice($ordered, 0, ShadowGate::MAX_FAILED_GATES);
    }

    /**
     * @param mixed $reason_codes
     * @return array<int,string>
     * @throws \InvalidArgumentException On unrecognized reasons.
     */
    private static function clean_reasons($reason_codes): array
    {
        if (!is_array($reason_codes)) {
            throw new \InvalidArgumentException('Shadow reasons must be an array.');
        }

        $clean = [];

        foreach ($reason_codes as $reason) {
            if (!is_string($reason) || !ShadowReason::is_valid($reason)) {
                throw new \InvalidArgumentException('Shadow reason is not recognized.');
            }

            if (!in_array($reason, $clean, true)) {
                $clean[] = $reason;
            }
        }

        sort($clean, SORT_STRING);

        return array_slice($clean, 0, ShadowReason::MAX_REASONS);
    }

    public function would_action(): string
    {
        return $this->would_action;
    }

    public function effective_action(): string
    {
        return $this->effective_action;
    }

    public function has_authorization_passed(): bool
    {
        return $this->authorization_passed;
    }

    /**
     * Request authority carried by this result: always none.
     * Hypothetical gate passage grants no power over any
     * request — stated as an accessor so future harnesses
     * cannot mistake would_action for permission.
     */
    public function request_authority(): string
    {
        return 'none';
    }

    /**
     * @return array<int,string>
     */
    public function failed_gate_codes(): array
    {
        return $this->failed_gate_codes;
    }

    /**
     * @return array<int,string>
     */
    public function reason_codes(): array
    {
        return $this->reason_codes;
    }

    public function policy_version(): int
    {
        return $this->policy_version;
    }

    /**
     * @return array<string,int>
     */
    public function model_versions(): array
    {
        return $this->model_versions;
    }

    public function candidate_revision(): int
    {
        return $this->candidate_revision;
    }

    public function candidate_id(): string
    {
        return $this->candidate_id;
    }

    public function duration(): ShadowDuration
    {
        return $this->duration;
    }

    public function mode(): string
    {
        return $this->mode;
    }

    /**
     * @return array<string,mixed> Bounded safe metadata.
     */
    public function describe(): array
    {
        return [
            'would_action'         => $this->would_action,
            'effective_action'     => $this->effective_action,
            'authorization_passed' => $this->authorization_passed,
            'request_authority'    => $this->request_authority(),
            'failed_gate_codes'    => $this->failed_gate_codes,
            'reason_codes'         => $this->reason_codes,
            'policy_version'       => $this->policy_version,
            'model_versions'       => $this->model_versions,
            'candidate_revision'   => $this->candidate_revision,
            'candidate_id'         => $this->candidate_id,
            'duration'             => $this->duration->describe(),
            'mode'                 => $this->mode,
        ];
    }
}
