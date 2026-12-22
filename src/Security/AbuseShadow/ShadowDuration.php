<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseShadow;

/**
 * Bounded hypothetical duration (M7.11, architecture only).
 *
 * A restrictive hypothetical without a duration is not
 * representable: every non-monitor recommendation carries
 * seconds plus a closed duration class, both capped. There
 * is no unlimited duration — the global maximum is an
 * architecture placeholder (provisional: candidate review
 * must tighten or justify it, never loosen it without
 * evidence), and no duration may ever be derived from an
 * unbounded function of reputation score.
 */
final class ShadowDuration
{
    public const CLASS_NONE     = 'none';
    public const CLASS_BRIEF    = 'brief';
    public const CLASS_STANDARD = 'standard';

    /**
     * @var array<int,string>
     */
    private const ALL_CLASSES = [
        self::CLASS_NONE,
        self::CLASS_BRIEF,
        self::CLASS_STANDARD,
    ];

    /**
     * Provisional global maximum (seconds). One hour is an
     * architecture placeholder, not a reviewed enforcement
     * value: any future candidate must propose its own
     * tighter cap with evidence. Brief caps at five minutes
     * by the same provisional logic.
     */
    public const GLOBAL_MAX_SECONDS = 3600;

    public const BRIEF_MAX_SECONDS = 300;

    /**
     * @var int Seconds, 0..GLOBAL_MAX_SECONDS.
     */
    private $seconds;

    /**
     * @var string Closed duration class for the seconds.
     */
    private $class;

    private function __construct(int $seconds, string $class)
    {
        $this->seconds = $seconds;
        $this->class   = $class;
    }

    /**
     * @throws \InvalidArgumentException On negative or uncapped durations.
     */
    public static function from_seconds(int $seconds): self
    {
        if ($seconds < 0 || $seconds > self::GLOBAL_MAX_SECONDS) {
            throw new \InvalidArgumentException('Shadow duration is out of range.');
        }

        if ($seconds === 0) {
            return new self(0, self::CLASS_NONE);
        }

        if ($seconds <= self::BRIEF_MAX_SECONDS) {
            return new self($seconds, self::CLASS_BRIEF);
        }

        return new self($seconds, self::CLASS_STANDARD);
    }

    public static function none(): self
    {
        return new self(0, self::CLASS_NONE);
    }

    /**
     * @return array<int,string>
     */
    public static function all_classes(): array
    {
        return self::ALL_CLASSES;
    }

    public static function is_valid_class(string $class): bool
    {
        return in_array($class, self::ALL_CLASSES, true);
    }

    public function seconds(): int
    {
        return $this->seconds;
    }

    public function class(): string
    {
        return $this->class;
    }

    /**
     * @return array<string,mixed> Bounded safe metadata.
     */
    public function describe(): array
    {
        return [
            'seconds' => $this->seconds,
            'class'   => $this->class,
        ];
    }
}
