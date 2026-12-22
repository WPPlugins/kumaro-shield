<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseShadow;

/**
 * Immutable gate-level authorization outcome (M7.11).
 *
 * Records how a hypothetical authorization evaluated: the
 * explicit per-gate PASS/FAIL map in fixed gate order, the
 * bounded failed-gate codes, and the resulting hypothetical
 * posture. Effective action is ALWAYS monitor — even a fully
 * passing synthetic evaluation authorizes nothing real
 * (there is no executor, no grant, no wiring). The
 * would_action names the bounded hypothetical ONLY when
 * every gate passed; otherwise it is MONITOR (nothing would
 * have happened, and the failed codes say why).
 *
 * Unexpected evaluation trouble fails closed against
 * authority (all gates FAIL, MONITOR throughout): pure
 * objects must never produce restrictive results from
 * uncertainty.
 */
final class ShadowAuthorizationResult
{
    /**
     * @var bool True only when every gate passed.
     */
    private $passed;

    /**
     * @var array<string,bool> Gate code => PASS(true)/FAIL(false),
     *     in ShadowGate order.
     */
    private $gates;

    /**
     * @var array<int,string> Bounded failed-gate codes.
     */
    private $failed_gate_codes;

    /**
     * @var string Bounded hypothetical action (MONITOR unless passed).
     */
    private $would_action;

    /**
     * @var string Always MONITOR in M7.11.
     */
    private $effective_action;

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
     * @param array<string,bool> $gates
     * @param array<int,mixed> $failed_gate_codes
     * @param array<int,mixed> $reason_codes
     * @param array<string,int> $model_versions
     * @param string $would_action
     * @param string $effective_action
     * @param int $policy_version
     * @param int $candidate_revision
     * @param string $candidate_id
     */
    private function __construct(
        bool $passed,
        array $gates,
        $failed_gate_codes,
        string $would_action,
        string $effective_action,
        $reason_codes,
        int $policy_version,
        array $model_versions,
        int $candidate_revision,
        string $candidate_id,
        ShadowDuration $duration
    ) {
        $this->passed            = $passed;
        $this->gates             = $gates;
        $this->failed_gate_codes = self::clean_codes($failed_gate_codes);
        $this->would_action      = $would_action;
        $this->effective_action  = $effective_action;
        $this->reason_codes      = self::clean_reasons($reason_codes);
        $this->policy_version    = $policy_version;
        $this->model_versions    = $model_versions;
        $this->candidate_revision = $candidate_revision;
        $this->candidate_id      = $candidate_id;
        $this->duration          = $duration;
    }

    /**
     * @param array<string,bool> $gates
     * @param array<int,mixed> $failed_gate_codes
     * @param array<int,mixed> $reason_codes
     * @param array<string,int> $model_versions
     * @param mixed $would_action
     * @param mixed $effective_action
     * @param mixed $policy_version
     * @param mixed $candidate_revision
     * @param mixed $candidate_id
     * @throws \InvalidArgumentException On any out-of-contract input.
     */
    public static function create(
        bool $passed,
        array $gates,
        $failed_gate_codes,
        $would_action,
        $effective_action,
        $reason_codes,
        $policy_version,
        $model_versions,
        $candidate_revision,
        $candidate_id,
        ShadowDuration $duration
    ): self {
        if (!is_string($would_action) || !ShadowAction::is_valid($would_action)) {
            throw new \InvalidArgumentException('Shadow authorization would-action is not recognized.');
        }

        if (!is_string($effective_action) || $effective_action !== ShadowAction::MONITOR) {
            throw new \InvalidArgumentException('Shadow authorization effective action must be monitor.');
        }

        if (!is_int($policy_version) || $policy_version < 1) {
            throw new \InvalidArgumentException('Shadow authorization policy version is out of range.');
        }

        if (!ShadowModelVersions::is_valid_map($model_versions)) {
            throw new \InvalidArgumentException('Shadow authorization model versions are malformed.');
        }

        /** @var array<string,int> $lineage Exact lineage, key-validated above. */
        $lineage = [];

        foreach (ShadowModelVersions::keys() as $key) {
            $lineage[$key] = ShadowModelVersions::require_int($model_versions, $key);
        }

        if (!is_int($candidate_revision) || $candidate_revision < 1) {
            throw new \InvalidArgumentException('Shadow authorization candidate revision is out of range.');
        }

        if (!is_string($candidate_id) || $candidate_id === '') {
            throw new \InvalidArgumentException('Shadow authorization candidate id is malformed.');
        }

        $expected_gates = [];

        foreach (ShadowGate::all() as $gate) {
            $expected_gates[$gate] = isset($gates[$gate]) ? (bool) $gates[$gate] : false;
        }

        return new self(
            $passed,
            $expected_gates,
            $failed_gate_codes,
            $would_action,
            $effective_action,
            $reason_codes,
            $policy_version,
            $lineage,
            $candidate_revision,
            $candidate_id,
            $duration
        );
    }

    /**
     * Fail-closed factory for unexpected evaluation trouble:
     * every gate FAILs, both actions read MONITOR, and the
     * reason trail records the error explicitly.
     *
     * @param array<string,int> $model_versions
     * @param mixed $policy_version
     * @param mixed $candidate_revision
     * @param mixed $candidate_id
     */
    public static function evaluation_error($policy_version, $model_versions, $candidate_revision, $candidate_id): self
    {
        $gates = [];

        foreach (ShadowGate::all() as $gate) {
            $gates[$gate] = false;
        }

        /** @var array<string,int> $lineage Validated lineage or current fallback. */
        $lineage = ShadowModelVersions::current();

        if (ShadowModelVersions::is_valid_map($model_versions)) {
            $lineage = [];

            foreach (ShadowModelVersions::keys() as $key) {
                $lineage[$key] = ShadowModelVersions::require_int($model_versions, $key);
            }
        }

        return new self(
            false,
            $gates,
            ShadowGate::all(),
            ShadowAction::MONITOR,
            ShadowAction::MONITOR,
            [ShadowReason::AUTHORIZATION_ERROR],
            is_int($policy_version) && $policy_version > 0 ? $policy_version : 1,
            $lineage,
            is_int($candidate_revision) && $candidate_revision > 0 ? $candidate_revision : 1,
            is_string($candidate_id) && $candidate_id !== '' ? $candidate_id : 'unknown',
            ShadowDuration::none()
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
            throw new \InvalidArgumentException('Shadow authorization reasons must be an array.');
        }

        $clean = [];

        foreach ($reason_codes as $reason) {
            if (!is_string($reason) || !ShadowReason::is_valid($reason)) {
                throw new \InvalidArgumentException('Shadow authorization reason is not recognized.');
            }

            if (!in_array($reason, $clean, true)) {
                $clean[] = $reason;
            }
        }

        sort($clean, SORT_STRING);

        return array_slice($clean, 0, ShadowReason::MAX_REASONS);
    }

    public function has_passed(): bool
    {
        return $this->passed;
    }

    /**
     * @return array<string,bool> Gate code => PASS/FAIL in fixed order.
     */
    public function gates(): array
    {
        return $this->gates;
    }

    /**
     * @return array<int,string> Failed-gate codes in gate order.
     */
    public function failed_gate_codes(): array
    {
        return $this->failed_gate_codes;
    }

    public function would_action(): string
    {
        return $this->would_action;
    }

    public function effective_action(): string
    {
        return $this->effective_action;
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

    /**
     * @return array<string,mixed> Bounded safe metadata.
     */
    public function describe(): array
    {
        return [
            'passed'             => $this->passed,
            'gates'              => $this->gates,
            'failed_gate_codes'  => $this->failed_gate_codes,
            'would_action'       => $this->would_action,
            'effective_action'   => $this->effective_action,
            'reason_codes'       => $this->reason_codes,
            'policy_version'     => $this->policy_version,
            'model_versions'     => $this->model_versions,
            'candidate_revision' => $this->candidate_revision,
            'candidate_id'       => $this->candidate_id,
            'duration'           => $this->duration->describe(),
        ];
    }
}
