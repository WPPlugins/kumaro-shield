<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Recovery;

/**
 * Bounded recovery-analysis explanation codes (M4.5 reasoning).
 *
 * Machine-oriented only: the UI maps these to human sentences.
 * Raw exception text, request data, and configuration dumps are
 * never explanation codes and never leave the analyzer.
 */
final class HardeningRecoveryExplanation
{
    public const CURRENT_MATCHES_DESIRED     = 'current_matches_desired';
    public const CURRENT_MATCHES_BEFORE      = 'current_matches_before';
    public const CURRENT_MATCHES_NEITHER     = 'current_matches_neither';
    public const CURRENT_MATCHES_BOTH        = 'current_matches_both';
    public const FRESH_ASSESSMENT_UNAVAILABLE = 'fresh_assessment_unavailable';
    public const FRESH_ASSESSMENT_UNSUPPORTED = 'fresh_assessment_unsupported';
    public const RECOVERY_POLICY_MISSING     = 'recovery_policy_missing';
    public const BEFORE_STATE_NOT_INTERPRETABLE = 'before_state_not_interpretable';
    public const DESIRED_STATE_UNKNOWN       = 'desired_state_unknown';
    public const POLICY_DRIFT                = 'policy_drift';
    public const UNSAFE_CONTROL_STATE        = 'unsafe_control_state';

    /**
     * @var array<string,int> Value to deterministic rank.
     */
    private const RANKS = [
        self::CURRENT_MATCHES_DESIRED       => 0,
        self::CURRENT_MATCHES_BEFORE        => 1,
        self::CURRENT_MATCHES_NEITHER       => 2,
        self::CURRENT_MATCHES_BOTH          => 3,
        self::FRESH_ASSESSMENT_UNAVAILABLE  => 4,
        self::FRESH_ASSESSMENT_UNSUPPORTED  => 5,
        self::RECOVERY_POLICY_MISSING       => 6,
        self::BEFORE_STATE_NOT_INTERPRETABLE => 7,
        self::DESIRED_STATE_UNKNOWN         => 8,
        self::POLICY_DRIFT                  => 9,
        self::UNSAFE_CONTROL_STATE          => 10,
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

    public static function current_matches_desired(): self
    {
        return new self(self::CURRENT_MATCHES_DESIRED, self::RANKS[self::CURRENT_MATCHES_DESIRED]);
    }

    public static function current_matches_before(): self
    {
        return new self(self::CURRENT_MATCHES_BEFORE, self::RANKS[self::CURRENT_MATCHES_BEFORE]);
    }

    public static function current_matches_neither(): self
    {
        return new self(self::CURRENT_MATCHES_NEITHER, self::RANKS[self::CURRENT_MATCHES_NEITHER]);
    }

    public static function current_matches_both(): self
    {
        return new self(self::CURRENT_MATCHES_BOTH, self::RANKS[self::CURRENT_MATCHES_BOTH]);
    }

    public static function fresh_assessment_unavailable(): self
    {
        return new self(self::FRESH_ASSESSMENT_UNAVAILABLE, self::RANKS[self::FRESH_ASSESSMENT_UNAVAILABLE]);
    }

    public static function fresh_assessment_unsupported(): self
    {
        return new self(self::FRESH_ASSESSMENT_UNSUPPORTED, self::RANKS[self::FRESH_ASSESSMENT_UNSUPPORTED]);
    }

    public static function recovery_policy_missing(): self
    {
        return new self(self::RECOVERY_POLICY_MISSING, self::RANKS[self::RECOVERY_POLICY_MISSING]);
    }

    public static function before_state_not_interpretable(): self
    {
        return new self(self::BEFORE_STATE_NOT_INTERPRETABLE, self::RANKS[self::BEFORE_STATE_NOT_INTERPRETABLE]);
    }

    public static function desired_state_unknown(): self
    {
        return new self(self::DESIRED_STATE_UNKNOWN, self::RANKS[self::DESIRED_STATE_UNKNOWN]);
    }

    public static function policy_drift(): self
    {
        return new self(self::POLICY_DRIFT, self::RANKS[self::POLICY_DRIFT]);
    }

    public static function unsafe_control_state(): self
    {
        return new self(self::UNSAFE_CONTROL_STATE, self::RANKS[self::UNSAFE_CONTROL_STATE]);
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::CURRENT_MATCHES_DESIRED,
            self::CURRENT_MATCHES_BEFORE,
            self::CURRENT_MATCHES_NEITHER,
            self::CURRENT_MATCHES_BOTH,
            self::FRESH_ASSESSMENT_UNAVAILABLE,
            self::FRESH_ASSESSMENT_UNSUPPORTED,
            self::RECOVERY_POLICY_MISSING,
            self::BEFORE_STATE_NOT_INTERPRETABLE,
            self::DESIRED_STATE_UNKNOWN,
            self::POLICY_DRIFT,
            self::UNSAFE_CONTROL_STATE,
        ];
    }

    /**
     * @throws \InvalidArgumentException When the value is not a known explanation code.
     */
    public static function from_string(string $value): self
    {
        if (!isset(self::RANKS[$value])) {
            throw new \InvalidArgumentException(
                sprintf('Invalid recovery explanation "%s".', $value) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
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

    public function equals(HardeningRecoveryExplanation $other): bool
    {
        return $this->value === $other->value;
    }
}
