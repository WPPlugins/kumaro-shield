<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Explicit shadow-mode value (M6.8).
 *
 * Shadow evaluation is either off or running as a
 * non-enforcing simulation — never a boolean that could be
 * misread as enforcement permission. Unknown input coerces
 * to OFF: shadow telemetry starts only through explicit
 * construction, never by accident.
 */
final class ShadowMode
{
    public const OFF    = 'off';
    public const SHADOW = 'shadow';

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

    public static function shadow(): self
    {
        return new self(self::SHADOW);
    }

    /**
     * Coerce untrusted input to a valid mode. Anything outside
     * the closed vocabulary becomes OFF — deny-by-default.
     *
     * @param mixed $candidate
     */
    public static function from_string($candidate): self
    {
        if ($candidate === self::SHADOW) {
            return new self(self::SHADOW);
        }

        return new self(self::OFF);
    }

    /**
     * @param mixed $candidate
     */
    public static function is_valid($candidate): bool
    {
        return $candidate === self::OFF || $candidate === self::SHADOW;
    }

    public function value(): string
    {
        return $this->value;
    }

    public function is_shadow(): bool
    {
        return $this->value === self::SHADOW;
    }

    public function equals(ShadowMode $other): bool
    {
        return $this->value === $other->value;
    }
}
