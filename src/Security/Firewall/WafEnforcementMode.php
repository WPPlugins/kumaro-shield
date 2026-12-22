<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Explicit enforcement-mode value (M6.10).
 *
 * Enforcement is either off or running as explicitly
 * injected controlled machinery — never a boolean, never
 * a truthy string, never an environment accident. Only the
 * exact literal 'controlled' constructs the controlled
 * value; every other input (including 'true', '1', 1,
 * 'yes', null, and unknown strings) coerces to OFF.
 * Production composition never constructs CONTROLLED.
 */
final class WafEnforcementMode
{
    public const OFF        = 'off';
    public const CONTROLLED = 'controlled';

    /**
     * @var string
     */
    private $value;

    private function __construct(string $value)
    {
        $this->value = $value;
    }

    public static function off(): self
    {
        return new self(self::OFF);
    }

    public static function controlled(): self
    {
        return new self(self::CONTROLLED);
    }

    /**
     * Strict construction from untrusted input. There is no
     * truthiness here: anything but the exact controlled
     * literal is OFF.
     *
     * @param mixed $candidate
     */
    public static function from_string($candidate): self
    {
        if ($candidate === self::CONTROLLED) {
            return new self(self::CONTROLLED);
        }

        return new self(self::OFF);
    }

    /**
     * @param mixed $candidate
     */
    public static function is_valid($candidate): bool
    {
        return $candidate === self::OFF || $candidate === self::CONTROLLED;
    }

    public function value(): string
    {
        return $this->value;
    }

    public function is_controlled(): bool
    {
        return $this->value === self::CONTROLLED;
    }

    public function equals(WafEnforcementMode $other): bool
    {
        return $this->value === $other->value;
    }
}
