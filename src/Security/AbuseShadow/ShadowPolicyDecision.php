<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseShadow;

/**
 * Immutable hypothetical policy recommendation (M7.11).
 *
 * What a synthetic candidate WOULD suggest for the assessed
 * evidence — a data value, never an instruction. It carries
 * no authority: authorization is a separate layer with its
 * own seventeen gates, and no executor exists anywhere to
 * act on this. MONITOR decisions (the only kind any current
 * production path can produce) carry zero duration.
 */
final class ShadowPolicyDecision
{
    /**
     * @var string Conceptual action.
     */
    private $action;

    /**
     * @var array<int,string> Closed, capped reason codes.
     */
    private $reason_codes;

    /**
     * @var int Policy version that produced this decision.
     */
    private $policy_version;

    /**
     * @var int Hypothetical duration seconds (0 for MONITOR).
     */
    private $max_duration_seconds;

    /**
     * @var string Closed confidence token.
     */
    private $confidence;

    /**
     * @param string $action
     * @param array<int,mixed> $reason_codes
     * @param int $policy_version
     * @param int $max_duration_seconds
     * @param string $confidence
     */
    private function __construct(string $action, $reason_codes, int $policy_version, int $max_duration_seconds, string $confidence)
    {
        $this->action               = $action;
        $this->reason_codes         = self::clean_reasons($reason_codes);
        $this->policy_version       = $policy_version;
        $this->max_duration_seconds = $max_duration_seconds;
        $this->confidence           = $confidence;
    }

    /**
     * @param array<int,mixed> $reason_codes
     * @param mixed $action
     * @param mixed $policy_version
     * @param mixed $max_duration_seconds
     * @param mixed $confidence
     * @throws \InvalidArgumentException On any out-of-contract input.
     */
    public static function create($action, $reason_codes, $policy_version, $max_duration_seconds, $confidence): self
    {
        if (!is_string($action) || !ShadowAction::is_valid($action)) {
            throw new \InvalidArgumentException('Shadow decision action is not recognized.');
        }

        if (!is_int($policy_version) || $policy_version < 1) {
            throw new \InvalidArgumentException('Shadow decision policy version is out of range.');
        }

        if (!is_int($max_duration_seconds)
            || $max_duration_seconds < 0
            || $max_duration_seconds > ShadowDuration::GLOBAL_MAX_SECONDS) {
            throw new \InvalidArgumentException('Shadow decision duration is out of range.');
        }

        if ($action === ShadowAction::MONITOR && $max_duration_seconds !== 0) {
            throw new \InvalidArgumentException('Shadow monitor decision must carry zero duration.');
        }

        if ($action !== ShadowAction::MONITOR && $max_duration_seconds < 1) {
            throw new \InvalidArgumentException('Shadow restrictive decision requires a positive duration.');
        }

        if (!is_string($confidence) || !in_array($confidence, ['low', 'medium', 'high'], true)) {
            throw new \InvalidArgumentException('Shadow decision confidence is not recognized.');
        }

        return new self($action, $reason_codes, $policy_version, $max_duration_seconds, $confidence);
    }

    /**
     * @param mixed $reason_codes
     * @return array<int,string>
     * @throws \InvalidArgumentException On unrecognized reasons.
     */
    private static function clean_reasons($reason_codes): array
    {
        if (!is_array($reason_codes)) {
            throw new \InvalidArgumentException('Shadow decision reasons must be an array.');
        }

        $clean = [];

        foreach ($reason_codes as $reason) {
            if (!is_string($reason) || !ShadowReason::is_valid($reason)) {
                throw new \InvalidArgumentException('Shadow decision reason is not recognized.');
            }

            if (!in_array($reason, $clean, true)) {
                $clean[] = $reason;
            }
        }

        sort($clean, SORT_STRING);

        return array_slice($clean, 0, ShadowReason::MAX_REASONS);
    }

    public function action(): string
    {
        return $this->action;
    }

    public function is_restrictive(): bool
    {
        return ShadowAction::is_restrictive($this->action);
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

    public function max_duration_seconds(): int
    {
        return $this->max_duration_seconds;
    }

    public function confidence(): string
    {
        return $this->confidence;
    }

    /**
     * @return array<string,mixed> Bounded safe metadata.
     */
    public function describe(): array
    {
        return [
            'action'               => $this->action,
            'reason_codes'         => $this->reason_codes,
            'policy_version'       => $this->policy_version,
            'max_duration_seconds' => $this->max_duration_seconds,
            'confidence'           => $this->confidence,
        ];
    }
}
