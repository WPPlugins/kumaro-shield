<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseShadow;

use Kumaro\Shield\Security\Abuse\AbuseVersions;
use Kumaro\Shield\Security\Abuse\FrequencyBands;
use Kumaro\Shield\Security\Abuse\ProbingAssessment;
use Kumaro\Shield\Security\Abuse\ReputationModel;
use Kumaro\Shield\Security\Abuse\RiskModel;

/**
 * Exact model-version lineage bound by hypothetical
 * authorization (M7.11).
 *
 * One key per M7.10-approved model. Authorization compares
 * these maps with strict equality: any drift in any bound
 * model fails the version gate, and a new revision never
 * inherits old authority. Centralized here so policy,
 * authority, and evidence cannot disagree on the key set.
 */
final class ShadowModelVersions
{
    public const KEY_CLASSIFIER  = 'classifier';
    public const KEY_FREQUENCY   = 'frequency';
    public const KEY_PROBING     = 'probing';
    public const KEY_REPUTATION  = 'reputation';
    public const KEY_RISK        = 'risk';

    /**
     * @var array<int,string>
     */
    private const KEYS = [
        self::KEY_CLASSIFIER,
        self::KEY_FREQUENCY,
        self::KEY_PROBING,
        self::KEY_REPUTATION,
        self::KEY_RISK,
    ];

    private function __construct()
    {
    }

    /**
     * @return array<int,string>
     */
    public static function keys(): array
    {
        return self::KEYS;
    }

    /**
     * The exact current lineage. Any future model change
     * alters this map, which by strict comparison invalidates
     * every previously issued authority automatically.
     *
     * @return array<string,int>
     */
    public static function current(): array
    {
        return [
            self::KEY_CLASSIFIER => AbuseVersions::CLASSIFIER_VERSION,
            self::KEY_FREQUENCY  => FrequencyBands::FREQUENCY_MODEL_VERSION,
            self::KEY_PROBING    => ProbingAssessment::PROBING_MODEL_VERSION,
            self::KEY_REPUTATION => ReputationModel::REPUTATION_MODEL_VERSION,
            self::KEY_RISK       => RiskModel::RISK_MODEL_VERSION,
        ];
    }

    /**
     * @param mixed $versions
     */
    public static function is_valid_map($versions): bool
    {
        if (!is_array($versions)) {
            return false;
        }

        $current = self::current();

        if (array_keys($versions) !== array_keys($current)) {
            return false;
        }

        foreach ($current as $key => $ignored) {
            if (!is_int($versions[$key]) || $versions[$key] < 1) {
                return false;
            }
        }

        unset($ignored);

        return true;
    }

    /**
     * Strict lineage equality: same keys in the same order
     * with identical versions.
     *
     * @param array<string,int> $left
     * @param array<string,int> $right
     */
    public static function equals(array $left, array $right): bool
    {
        return $left === $right;
    }

    /**
     * Read one lineage value strictly: the map must be an
     * array holding a positive int at the key. Anything
     * else throws (fail-closed lineage reads).
     *
     * @param mixed $versions
     * @param mixed $key
     * @throws \InvalidArgumentException On unreadable values.
     */
    public static function require_int($versions, $key): int
    {
        if (!is_array($versions) || !is_string($key)) {
            throw new \InvalidArgumentException('Shadow lineage read is malformed.');
        }

        if (!array_key_exists($key, $versions)) {
            throw new \InvalidArgumentException('Shadow lineage is missing a key.');
        }

        $value = $versions[$key];

        if (!is_int($value) || $value < 1) {
            throw new \InvalidArgumentException('Shadow lineage value is out of range.');
        }

        return $value;
    }
}
