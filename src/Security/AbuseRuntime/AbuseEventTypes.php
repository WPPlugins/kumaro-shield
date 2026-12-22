<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseRuntime;

/**
 * Bounded M7 monitor-mode event vocabulary (M7.8).
 *
 * Exactly two types have well-defined runtime semantics:
 * - abuse.signal_observed: notable but sub-threshold bounded
 *   intelligence was observed (descriptive, never a verdict).
 * - abuse.threshold_observed: an intelligence band or condition
 *   was observed (for example elevated risk or strong automation
 *   shape). "Threshold" here names an observed intelligence
 *   band — it is NOT an enforcement threshold, and no
 *   enforcement exists in M7.8.
 *
 * The M7.1 proposal `abuse.classification_changed` is
 * deliberately NOT defined: it would require persisted
 * per-actor classification history that M7.6 intentionally does
 * not store, and fabricating a "previous classification" to
 * fill the gap would be dishonest telemetry. It stays deferred
 * until a milestone defines honest history semantics.
 *
 * No enforcement vocabulary exists and must not be added
 * here: observation rows only, never denial rows. Monitor
 * mode observes only.
 */
final class AbuseEventTypes
{
    public const SIGNAL_OBSERVED = 'abuse.signal_observed';

    public const THRESHOLD_OBSERVED = 'abuse.threshold_observed';

    /**
     * @var array<int,string>
     */
    private const ALL = [
        self::SIGNAL_OBSERVED,
        self::THRESHOLD_OBSERVED,
    ];

    private function __construct()
    {
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return self::ALL;
    }

    public static function is_valid(string $value): bool
    {
        return in_array($value, self::ALL, true);
    }
}
