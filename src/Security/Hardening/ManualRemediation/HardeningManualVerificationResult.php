<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\ManualRemediation;

/**
 * Bounded fresh-verification result (M4.7 tracking).
 *
 * Records what the fresh live M4.1 inspection said when a
 * verified resolution was attempted or recorded. Only
 * compliant ever accompanies verified_resolved; every other
 * terminal or active state keeps not_run so no stored code
 * can fake compliance. The remaining values exist so stored
 * rows, audit context, and outcomes share one vocabulary —
 * a failed verification attempt itself writes nothing.
 *
 * - not_run: no verified resolution has been recorded.
 * - compliant: fresh inspection reports compliant under the
 *   unchanged desired policy.
 * - non_compliant: fresh inspection still reports a
 *   violation.
 * - indeterminate: the current state could not be safely
 *   established.
 * - unsupported: the control does not apply here.
 * - policy_drift: the desired policy changed since the case
 *   was opened, so the old issue cannot be called resolved.
 */
final class HardeningManualVerificationResult
{
    public const NOT_RUN       = 'not_run';
    public const COMPLIANT     = 'compliant';
    public const NON_COMPLIANT = 'non_compliant';
    public const INDETERMINATE = 'indeterminate';
    public const UNSUPPORTED   = 'unsupported';
    public const POLICY_DRIFT  = 'policy_drift';

    /**
     * @var array<string,int> Value to deterministic rank.
     */
    private const RANKS = [
        self::NOT_RUN       => 0,
        self::COMPLIANT     => 1,
        self::NON_COMPLIANT => 2,
        self::INDETERMINATE => 3,
        self::UNSUPPORTED   => 4,
        self::POLICY_DRIFT  => 5,
    ];

    /**
     * @var string
     */
    private $value;

    /**
     * @var int
     */
    private $rank;

    private function __construct(string $value, int $rank)
    {
        $this->value = $value;
        $this->rank  = $rank;
    }

    public static function not_run(): self
    {
        return new self(self::NOT_RUN, self::RANKS[self::NOT_RUN]);
    }

    public static function compliant(): self
    {
        return new self(self::COMPLIANT, self::RANKS[self::COMPLIANT]);
    }

    public static function non_compliant(): self
    {
        return new self(self::NON_COMPLIANT, self::RANKS[self::NON_COMPLIANT]);
    }

    public static function indeterminate(): self
    {
        return new self(self::INDETERMINATE, self::RANKS[self::INDETERMINATE]);
    }

    public static function unsupported(): self
    {
        return new self(self::UNSUPPORTED, self::RANKS[self::UNSUPPORTED]);
    }

    public static function policy_drift(): self
    {
        return new self(self::POLICY_DRIFT, self::RANKS[self::POLICY_DRIFT]);
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::NOT_RUN,
            self::COMPLIANT,
            self::NON_COMPLIANT,
            self::INDETERMINATE,
            self::UNSUPPORTED,
            self::POLICY_DRIFT,
        ];
    }

    /**
     * @throws \InvalidArgumentException When the value is not a known result.
     */
    public static function from_string(string $value): self
    {
        if (!isset(self::RANKS[$value])) {
            throw new \InvalidArgumentException(
                sprintf('Invalid manual verification result "%s".', $value) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }

        return new self($value, self::RANKS[$value]);
    }

    public function value(): string
    {
        return $this->value;
    }

    public function rank(): int
    {
        return $this->rank;
    }

    public function equals(HardeningManualVerificationResult $other): bool
    {
        return $this->value === $other->value;
    }
}
