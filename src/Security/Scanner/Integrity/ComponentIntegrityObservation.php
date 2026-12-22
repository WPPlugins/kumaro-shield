<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Integrity;

use Kumaro\Shield\Security\Scanner\Component\ComponentProvenance;

/**
 * Immutable component integrity observation (M5.5 foundation).
 *
 * Bounded evidence about one component-relative path — never a
 * verdict. The permanent invariant (shared with M5.4 core
 * evidence): CHECKSUM_MISMATCH and MATCHED exist if and only if a
 * complete stable digest was compared on the observation's
 * algorithm (mismatch additionally requires the observed digest to
 * miss every accepted reference digest — published readme
 * soft-edits list several). Every situation without such a
 * comparison — unreadable, unstable, disappeared mid-scan, too
 * large, hash failure, type change, unsafe target, missing file,
 * component extra — carries NO observed digest and a distinct
 * type. Digests are overwhelmingly public release bytes; they stay
 * in memory for this session only and are never persisted by M5.5
 * (no findings tables exist).
 */
final class ComponentIntegrityObservation
{
    public const MATCHED                         = 'matched';
    public const CHECKSUM_MISMATCH               = 'checksum_mismatch';
    public const EXPECTED_COMPONENT_FILE_MISSING = 'expected_component_file_missing';
    public const EXPECTED_COMPONENT_FILE_TYPE_CHANGED = 'expected_component_file_type_changed';
    public const UNSAFE_TARGET                   = 'unsafe_target';
    public const EXTRA_COMPONENT_FILE            = 'extra_component_file';
    public const UNREADABLE_FILE                 = 'unreadable_file';
    public const UNSTABLE_FILE                   = 'unstable_file';
    public const HASH_FAILED                     = 'hash_failed';
    public const FILE_TOO_LARGE                  = 'file_too_large';

    /**
     * @var string Component-relative path.
     */
    private $relative;

    /**
     * @var string
     */
    private $type;

    /**
     * @var string|null Compared algorithm (null when nothing was compared).
     */
    private $algorithm;

    /**
     * @var array{md5:string[],sha256:string[]} Accepted reference digests (empty unless entry-bound).
     */
    private $expected;

    /**
     * @var string|null Observed complete digest (match/mismatch only).
     */
    private $observed;

    /**
     * @var string Reference provenance carried for evidence tracing.
     */
    private $provenance;

    /**
     * @param array{md5:string[],sha256:string[]} $expected Already cleaned accepted digests.
     */
    private function __construct(
        string $relative,
        string $type,
        ?string $algorithm,
        array $expected,
        ?string $observed,
        string $provenance
    ) {
        $this->relative   = $relative;
        $this->type       = $type;
        $this->algorithm  = $algorithm;
        $this->expected   = $expected;
        $this->observed   = $observed;
        $this->provenance = $provenance;
    }

    /**
     * @param array{md5:string[],sha256:string[]}|array<array-key,mixed> $expected
     *
     * @throws \InvalidArgumentException On malformed observations.
     */
    public static function create(
        string $type,
        string $relative,
        ?string $algorithm,
        array $expected,
        ?string $observed,
        string $provenance
    ): self {
        if ($type !== self::MATCHED
            && $type !== self::CHECKSUM_MISMATCH
            && $type !== self::EXPECTED_COMPONENT_FILE_MISSING
            && $type !== self::EXPECTED_COMPONENT_FILE_TYPE_CHANGED
            && $type !== self::UNSAFE_TARGET
            && $type !== self::EXTRA_COMPONENT_FILE
            && $type !== self::UNREADABLE_FILE
            && $type !== self::UNSTABLE_FILE
            && $type !== self::HASH_FAILED
            && $type !== self::FILE_TOO_LARGE) {
            throw new \InvalidArgumentException('Invalid component integrity observation type.');
        }

        if ($relative === '' || strpos($relative, "\0") !== false) {
            throw new \InvalidArgumentException('Observation path must be non-empty and NUL-free.');
        }

        if ($provenance !== ComponentProvenance::WORDPRESS_ORG) {
            throw new \InvalidArgumentException('Unknown observation provenance.');
        }

        $clean_expected = self::clean_digest_map($expected);

        if ($clean_expected === null) {
            throw new \InvalidArgumentException('Observation expected digests malformed.');
        }

        if ($type === self::MATCHED || $type === self::CHECKSUM_MISMATCH) {
            if ($algorithm !== ComponentHashResult::ALGORITHM_MD5
                && $algorithm !== ComponentHashResult::ALGORITHM_SHA256) {
                throw new \InvalidArgumentException('Compared observations require an algorithm.');
            }

            $accepted = $clean_expected[$algorithm];

            if ($accepted === []) {
                throw new \InvalidArgumentException('Compared observations require accepted digests for their algorithm.');
            }

            if ($type === self::MATCHED) {
                if (!is_string($observed) || !in_array($observed, $accepted, true)) {
                    throw new \InvalidArgumentException('Matched observations require the observed digest among the accepted digests.');
                }
            } else {
                if (!is_string($observed) || !self::is_digest_for($observed, $algorithm) || in_array($observed, $accepted, true)) {
                    throw new \InvalidArgumentException('Mismatch observations require a complete non-matching digest.');
                }
            }
        } elseif ($type === self::EXPECTED_COMPONENT_FILE_MISSING
            || $type === self::EXPECTED_COMPONENT_FILE_TYPE_CHANGED
            || $type === self::UNSAFE_TARGET) {
            // Attributed to a specific manifest entry: the accepted
            // digests are public reference evidence of what should
            // be there; observed stays null because no comparison
            // was performed — absent, wrong-typed, or refused.
            if ($algorithm !== ComponentHashResult::ALGORITHM_MD5
                && $algorithm !== ComponentHashResult::ALGORITHM_SHA256) {
                throw new \InvalidArgumentException('Entry-bound anomaly observations require an algorithm.');
            }

            if ($clean_expected['md5'] === [] && $clean_expected['sha256'] === []) {
                throw new \InvalidArgumentException('Entry-bound anomaly observations require accepted digests.');
            }

            if ($observed !== null) {
                throw new \InvalidArgumentException('Anomaly observations carry no observed digest.');
            }
        } else {
            if ($algorithm !== null) {
                throw new \InvalidArgumentException('Uncompared observations carry no algorithm.');
            }

            if ($clean_expected !== ['md5' => [], 'sha256' => []] || $observed !== null) {
                throw new \InvalidArgumentException('Uncompared observations carry no digests.');
            }
        }

        return new self($relative, $type, $algorithm, $clean_expected, $observed, $provenance);
    }

    /**
     * @param array<array-key,mixed> $map
     * @return array{md5:string[],sha256:string[]}|null
     */
    private static function clean_digest_map(array $map): ?array
    {
        if (!array_key_exists('md5', $map) || !array_key_exists('sha256', $map) || count($map) !== 2) {
            return null;
        }

        $clean = [];

        foreach (['md5', 'sha256'] as $algorithm) {
            $value = $map[$algorithm];

            if (!is_array($value)) {
                return null;
            }

            $pattern = $algorithm === 'sha256' ? '/^[0-9a-f]{64}$/' : '/^[0-9a-f]{32}$/';
            $list    = [];

            foreach (array_values($value) as $digest) {
                if (!is_string($digest) || preg_match($pattern, $digest) !== 1) {
                    return null;
                }

                $list[] = $digest;
            }

            $clean[$algorithm] = $list;
        }

        return ['md5' => $clean['md5'], 'sha256' => $clean['sha256']];
    }

    private static function is_digest_for(string $value, string $algorithm): bool
    {
        $pattern = $algorithm === ComponentHashResult::ALGORITHM_SHA256 ? '/^[0-9a-f]{64}$/' : '/^[0-9a-f]{32}$/';

        return preg_match($pattern, $value) === 1;
    }

    /**
     * @return array{md5:string[],sha256:string[]}
     */
    public static function empty_digests(): array
    {
        return ['md5' => [], 'sha256' => []];
    }

    public function relative(): string
    {
        return $this->relative;
    }

    public function type(): string
    {
        return $this->type;
    }

    public function algorithm(): ?string
    {
        return $this->algorithm;
    }

    /**
     * @return array{md5:string[],sha256:string[]}
     */
    public function expected(): array
    {
        return $this->expected;
    }

    public function observed(): ?string
    {
        return $this->observed;
    }

    public function provenance(): string
    {
        return $this->provenance;
    }

    /**
     * Terminal per-path state: observations that settle a manifest
     * path for this session, so crash re-feeds collapse
     * deterministically by path. Missing files reconcile at
     * finalize; extras never settle a manifest path.
     */
    public function is_terminal_for_path(): bool
    {
        return $this->type === self::MATCHED
            || $this->type === self::CHECKSUM_MISMATCH
            || $this->type === self::EXPECTED_COMPONENT_FILE_TYPE_CHANGED
            || $this->type === self::UNSAFE_TARGET
            || $this->type === self::UNREADABLE_FILE
            || $this->type === self::UNSTABLE_FILE
            || $this->type === self::HASH_FAILED
            || $this->type === self::FILE_TOO_LARGE;
    }
}
