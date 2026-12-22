<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

/**
 * Scan coverage attestation for finding resolution (M5.9
 * foundation).
 *
 * Resolution-by-absence is only safe when the scan scope that
 * just completed actually covered the finding's source: a
 * PARTIAL, FAILED, CANCELLED, or PAUSED scope must never
 * resolve anything, and one source's completed coverage must
 * never resolve another source's findings. The repository
 * enforces both structurally: resolve_absent() rejects any
 * coverage that is not complete, and resolves only rows of the
 * stated source type.
 *
 * PARTIAL_SCAN_NEVER_RESOLVES_FINDINGS is therefore not a
 * calling convention — it is a constructor-level invariant of
 * this object, checked before any row is touched.
 */
final class FindingCoverage
{
    public const SCOPE_FULL      = 'full';
    public const SCOPE_ZONE      = 'zone';
    public const SCOPE_COMPONENT = 'component';

    public const MAX_SCOPE_TARGET_LENGTH = 256;

    /**
     * @var string
     */
    private $source_type;

    /**
     * @var string
     */
    private $scope;

    /**
     * @var string
     */
    private $scope_target;

    /**
     * @var bool
     */
    private $complete;

    private function __construct()
    {
    }

    /**
     * @throws \InvalidArgumentException On malformed coverage.
     */
    public static function create(
        string $source_type,
        string $scope,
        string $scope_target,
        bool $complete
    ): self {
        FindingSourceType::assert_valid($source_type);

        if ($scope !== self::SCOPE_FULL && $scope !== self::SCOPE_ZONE && $scope !== self::SCOPE_COMPONENT) {
            throw new \InvalidArgumentException('Invalid finding coverage scope.');
        }

        if ($scope_target === ''
            || strlen($scope_target) > self::MAX_SCOPE_TARGET_LENGTH
            || strpos($scope_target, "\0") !== false) {
            throw new \InvalidArgumentException('Finding coverage target must be bounded and NUL-free.');
        }

        $instance = new self();
        $instance->source_type  = $source_type;
        $instance->scope        = $scope;
        $instance->scope_target = $scope_target;
        $instance->complete     = $complete;

        return $instance;
    }

    public static function completed(string $source_type, string $scope, string $scope_target): self
    {
        return self::create($source_type, $scope, $scope_target, true);
    }

    public static function partial(string $source_type, string $scope, string $scope_target): self
    {
        return self::create($source_type, $scope, $scope_target, false);
    }

    /**
     * Fail closed: incomplete coverage can never authorize
     * resolution-by-absence.
     *
     * @throws \InvalidArgumentException When coverage is incomplete.
     */
    public function require_complete(): void
    {
        if (!$this->complete) {
            throw new \InvalidArgumentException('Only completed scan coverage may resolve findings.');
        }
    }

    public function source_type(): string
    {
        return $this->source_type;
    }

    public function scope(): string
    {
        return $this->scope;
    }

    public function scope_target(): string
    {
        return $this->scope_target;
    }

    public function complete(): bool
    {
        return $this->complete;
    }
}
