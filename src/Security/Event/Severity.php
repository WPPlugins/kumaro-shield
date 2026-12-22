<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Event;

/**
 * Fixed severity model (M2.1 foundation, PHP 7.4 compatible — no enums).
 *
 * Stable machine values with deterministic ordering via rank():
 *
 *   info      Diagnostic/observational signal. No action implied.
 *   low       Minor anomaly worth recording (e.g. unusual but benign pattern).
 *   medium    Suspicious activity meriting attention (e.g. repeated failures).
 *   high      Likely malicious or integrity-threatening activity.
 *   critical  Active compromise or imminent severe impact.
 *
 * Most findings are info/low/medium; `critical` is reserved for rare,
 * high-confidence severe outcomes — never a default. No numeric CVSS
 * semantics are attached; rank() exists only for deterministic
 * comparison by future risk/reporting code.
 */
final class Severity
{
    public const INFO     = 'info';
    public const LOW      = 'low';
    public const MEDIUM   = 'medium';
    public const HIGH     = 'high';
    public const CRITICAL = 'critical';

    /**
     * @var array<string,int> Severity value to deterministic rank.
     */
    private const RANKS = [
        self::INFO     => 0,
        self::LOW      => 1,
        self::MEDIUM   => 2,
        self::HIGH     => 3,
        self::CRITICAL => 4,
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

    public static function info(): self
    {
        return new self(self::INFO, self::RANKS[self::INFO]);
    }

    public static function low(): self
    {
        return new self(self::LOW, self::RANKS[self::LOW]);
    }

    public static function medium(): self
    {
        return new self(self::MEDIUM, self::RANKS[self::MEDIUM]);
    }

    public static function high(): self
    {
        return new self(self::HIGH, self::RANKS[self::HIGH]);
    }

    public static function critical(): self
    {
        return new self(self::CRITICAL, self::RANKS[self::CRITICAL]);
    }

    /**
     * @throws \InvalidArgumentException When the value is not a known severity.
     */
    public static function from_string(string $value): self
    {
        if (!isset(self::RANKS[$value])) {
            throw new \InvalidArgumentException(
                sprintf('Invalid severity "%s". Use info, low, medium, high or critical.', $value) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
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

    /**
     * Whether this severity meets or exceeds another (deterministic order).
     */
    public function is_at_least(Severity $other): bool
    {
        return $this->rank >= $other->rank;
    }

    public function equals(Severity $other): bool
    {
        return $this->value === $other->value;
    }
}
