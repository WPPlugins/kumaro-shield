<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Integrity;

use Kumaro\Shield\Security\Scanner\Reference\CoreChecksumManifest;

/**
 * Immutable core integrity observation (M5.4 foundation, M5.4A
 * evidence semantics).
 *
 * Bounded evidence about one relative path — never a verdict. The
 * permanent invariant: CHECKSUM_MISMATCH and MATCHED exist if and
 * only if a complete stable digest was compared (mismatch
 * additionally requires difference). Every situation without such
 * a comparison — unreadable, unstable, disappeared mid-scan, too
 * large, hash failure, type change, unsafe target, missing file,
 * managed-area extra — carries NO observed digest and a distinct
 * type. Digests are MD5 values of overwhelmingly public WordPress
 * core bytes (or of files claiming that identity); they stay in
 * memory for this session only and are never persisted by M5.4 (no
 * findings tables exist).
 */
final class CoreIntegrityObservation
{
    public const MATCHED                    = 'matched';
    public const CHECKSUM_MISMATCH          = 'checksum_mismatch';
    public const EXPECTED_FILE_MISSING      = 'expected_file_missing';
    public const EXPECTED_FILE_TYPE_CHANGED = 'expected_file_type_changed';
    public const UNSAFE_TARGET              = 'unsafe_target';
    public const EXTRA_IN_CORE_MANAGED_AREA = 'extra_in_core_managed_area';
    public const UNREADABLE_FILE            = 'unreadable_file';
    public const UNSTABLE_FILE              = 'unstable_file';
    public const HASH_FAILED                = 'hash_failed';
    public const FILE_TOO_LARGE             = 'file_too_large';

    /**
     * @var string
     */
    private $relative;

    /**
     * @var string
     */
    private $type;

    /**
     * @var string|null Expected MD5 (reference-covered outcomes only).
     */
    private $expected;

    /**
     * @var string|null Observed complete MD5 (match/mismatch only).
     */
    private $observed;

    /**
     * @var string Manifest provenance carried for evidence tracing.
     */
    private $provenance;

    private function __construct(string $relative, string $type, ?string $expected, ?string $observed, string $provenance)
    {
        $this->relative   = $relative;
        $this->type       = $type;
        $this->expected   = $expected;
        $this->observed   = $observed;
        $this->provenance = $provenance;
    }

    /**
     * @throws \InvalidArgumentException On malformed observations.
     */
    public static function create(string $type, string $relative, ?string $expected, ?string $observed, string $provenance): self
    {
        if ($type !== self::MATCHED
            && $type !== self::CHECKSUM_MISMATCH
            && $type !== self::EXPECTED_FILE_MISSING
            && $type !== self::EXPECTED_FILE_TYPE_CHANGED
            && $type !== self::UNSAFE_TARGET
            && $type !== self::EXTRA_IN_CORE_MANAGED_AREA
            && $type !== self::UNREADABLE_FILE
            && $type !== self::UNSTABLE_FILE
            && $type !== self::HASH_FAILED
            && $type !== self::FILE_TOO_LARGE) {
            throw new \InvalidArgumentException('Invalid integrity observation type.');
        }

        if ($relative === '' || strpos($relative, "\0") !== false) {
            throw new \InvalidArgumentException('Observation path must be non-empty and NUL-free.');
        }

        if ($provenance !== CoreChecksumManifest::PROVENANCE_WORDPRESS_ORG_LIVE) {
            throw new \InvalidArgumentException('Unknown observation provenance.');
        }

        if ($type === self::MATCHED) {
            if ($expected === null
                || $observed === null
                || !self::is_digest($expected)
                || !self::is_digest($observed)
                || !hash_equals($expected, $observed)) {
                throw new \InvalidArgumentException('Matched observations require equal digests.');
            }
        } elseif ($type === self::CHECKSUM_MISMATCH) {
            if ($expected === null || $observed === null) {
                throw new \InvalidArgumentException('Mismatch observations require both digests: no digest, no mismatch verdict.');
            }

            if (!self::is_digest($expected) || !self::is_digest($observed) || hash_equals($expected, $observed)) {
                throw new \InvalidArgumentException('Mismatch observations require differing valid digests.');
            }
        } elseif ($type === self::EXPECTED_FILE_MISSING) {
            // Missing files may carry the expected digest (public
            // reference evidence of what should be there); observed
            // stays null — nothing was read.
            if ($expected !== null && !self::is_digest($expected)) {
                throw new \InvalidArgumentException('Missing observations require a valid expected digest or none.');
            }

            if ($observed !== null) {
                throw new \InvalidArgumentException('Missing observations carry no observed digest.');
            }
        } elseif ($type === self::EXPECTED_FILE_TYPE_CHANGED || $type === self::UNSAFE_TARGET) {
            // A persistent anomaly attributed to a specific manifest
            // entry: the expected digest is public reference evidence
            // of what should be there; observed stays null because no
            // comparison was performed — deliberately refused (unsafe)
            // or impossible (wrong type).
            if (!self::is_digest($expected)) {
                throw new \InvalidArgumentException('Anomaly observations require the expected digest.');
            }

            if ($observed !== null) {
                throw new \InvalidArgumentException('Anomaly observations carry no observed digest.');
            }
        } elseif ($expected !== null || $observed !== null) {
            throw new \InvalidArgumentException('Only match/mismatch/missing/anomaly observations carry digests.');
        }

        return new self($relative, $type, $expected, $observed, $provenance);
    }

    private static function is_digest(?string $value): bool
    {
        return is_string($value) && preg_match('/^[0-9a-f]{32}$/', $value) === 1;
    }

    public function relative(): string
    {
        return $this->relative;
    }

    public function type(): string
    {
        return $this->type;
    }

    public function expected(): ?string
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
     * Terminal per-path state for missing-file reconciliation:
     * observations that settle a manifest path for this session, so
     * crash re-feeds collapse deterministically by path.
     */
    public function is_terminal_for_path(): bool
    {
        return $this->type === self::MATCHED
            || $this->type === self::CHECKSUM_MISMATCH
            || $this->type === self::EXPECTED_FILE_TYPE_CHANGED
            || $this->type === self::UNSAFE_TARGET
            || $this->type === self::UNREADABLE_FILE
            || $this->type === self::UNSTABLE_FILE
            || $this->type === self::HASH_FAILED
            || $this->type === self::FILE_TOO_LARGE;
    }
}
