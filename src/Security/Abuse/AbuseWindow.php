<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Typed bounded window specification (M7.2).
 *
 * Three named windows from the M7.1 architecture; durations
 * are named internal constants (proposals awaiting M7.4–M7.7
 * validation), never request-supplied values. Bucketing is a
 * deterministic pure function of (timestamp, window): buckets
 * align to epoch multiples, transitions are exact, and
 * backwards clock movement lands events in older buckets —
 * splitting counts, never creating negative windows.
 */
final class AbuseWindow
{
    public const BURST      = 'burst';
    public const BEHAVIOR   = 'behavior';
    public const REPUTATION = 'reputation';

    public const BURST_SECONDS      = 300;
    public const BEHAVIOR_SECONDS   = 3600;
    public const REPUTATION_SECONDS = 86400;

    /**
     * Upper bound for sane state times (2100-01-01 UTC).
     * Anything beyond is rejected, never stored.
     */
    public const MAX_TIMESTAMP = 4102444800;

    /**
     * @var array<string,int>
     */
    private const DURATIONS = [
        self::BURST      => self::BURST_SECONDS,
        self::BEHAVIOR   => self::BEHAVIOR_SECONDS,
        self::REPUTATION => self::REPUTATION_SECONDS,
    ];

    private function __construct()
    {
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [self::BURST, self::BEHAVIOR, self::REPUTATION];
    }

    public static function is_valid(string $window): bool
    {
        return isset(self::DURATIONS[$window]);
    }

    /**
     * @throws \InvalidArgumentException When the window is unknown.
     */
    public static function duration(string $window): int
    {
        if (!isset(self::DURATIONS[$window])) {
            throw new \InvalidArgumentException('Abuse window is not recognized.');
        }

        return self::DURATIONS[$window];
    }

    /**
     * Deterministic epoch bucket for a timestamp.
     *
     * @throws \InvalidArgumentException On unknown window or
     *     negative/out-of-range timestamp.
     */
    public static function bucket_id(int $timestamp, string $window): int
    {
        self::assert_sane_timestamp($timestamp);

        return (int) floor($timestamp / self::duration($window));
    }

    /**
     * First second (inclusive) of a bucket.
     *
     * @throws \InvalidArgumentException On negative bucket id.
     */
    public static function bucket_start(int $bucket_id, string $window): int
    {
        if ($bucket_id < 0) {
            throw new \InvalidArgumentException('Abuse bucket id cannot be negative.');
        }

        return $bucket_id * self::duration($window);
    }

    /**
     * Last second (inclusive) of a bucket.
     *
     * @throws \InvalidArgumentException On negative bucket id.
     */
    public static function bucket_end(int $bucket_id, string $window): int
    {
        return self::bucket_start($bucket_id, $window) + self::duration($window) - 1;
    }

    /**
     * @throws \InvalidArgumentException On nonsensical state times.
     */
    public static function assert_sane_timestamp(int $timestamp): void
    {
        if ($timestamp < 0 || $timestamp > self::MAX_TIMESTAMP) {
            throw new \InvalidArgumentException('Abuse timestamp is out of range.');
        }
    }
}
