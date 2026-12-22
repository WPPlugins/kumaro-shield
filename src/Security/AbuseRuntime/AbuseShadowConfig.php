<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseRuntime;

use Kumaro\Shield\Security\AbuseShadow\ShadowAuthority;
use Kumaro\Shield\Security\AbuseShadow\ShadowMode;
use Kumaro\Shield\Security\AbuseShadow\ShadowPolicy;

/**
 * Explicit internal shadow-validation package (M7.12).
 *
 * The only way to enable the internal shadow path: explicitly
 * construct this object in PHP and hand it to
 * AbuseRuntime::create_with_shadow(). There is no admin
 * setting, database option, REST/AJAX parameter, query
 * parameter, cookie, header, environment variable, public
 * constant, CLI flag, or any other client-controlled switch
 * that can produce one — the constructor IS the opt-in, and
 * normal production composition never calls it (it builds
 * AbuseRuntime directly, which defaults to OFF).
 *
 * Carries exactly what the downstream hypothetical needs:
 * the synthetic candidate policy, its candidate-specific
 * authority, and the synthetic global gate value. The
 * global gate defaults to false so ordinary internal
 * constructions without an explicit synthetic grant cannot
 * obtain a restrictive hypothetical authorization; the
 * synthetic all-pass harness passes true explicitly.
 *
 * Pure value object: no WordPress API, no superglobal, no
 * store, no dispatcher, no clock, no I/O of any kind.
 */
final class AbuseShadowConfig
{
    /**
     * @var string Closed shadow mode (OFF|INTERNAL_SHADOW).
     */
    private $mode;

    /**
     * @var ShadowPolicy|null Synthetic candidate policy (null when OFF).
     */
    private $policy;

    /**
     * @var ShadowAuthority|null Candidate-specific authority (null when OFF).
     */
    private $authority;

    /**
     * @var bool Synthetic global-enforcement gate value.
     */
    private $global_enabled;

    private function __construct(string $mode, ?ShadowPolicy $policy, ?ShadowAuthority $authority, bool $global_enabled)
    {
        $this->mode           = $mode;
        $this->policy         = $policy;
        $this->authority      = $authority;
        $this->global_enabled = $global_enabled;
    }

    /**
     * Default production stance: shadow OFF, no policy, no
     * authority, global gate false. Zero shadow evaluation
     * and zero shadow events follow by construction.
     */
    public static function disabled(): self
    {
        return new self(ShadowMode::OFF, null, null, false);
    }

    /**
     * Explicit internal opt-in: synthetic policy plus its
     * candidate-specific authority, with an explicit global
     * gate value (false unless the harness deliberately
     * supplies a synthetic all-pass grant).
     */
    public static function create_internal(
        ShadowPolicy $policy,
        ShadowAuthority $authority,
        bool $global_enabled = false
    ): self {
        return new self(ShadowMode::INTERNAL_SHADOW, $policy, $authority, $global_enabled);
    }

    public function mode(): string
    {
        return $this->mode;
    }

    public function is_enabled(): bool
    {
        return $this->mode === ShadowMode::INTERNAL_SHADOW
            && $this->policy instanceof ShadowPolicy
            && $this->authority instanceof ShadowAuthority;
    }

    public function policy(): ?ShadowPolicy
    {
        return $this->policy;
    }

    public function authority(): ?ShadowAuthority
    {
        return $this->authority;
    }

    public function is_global_enabled(): bool
    {
        return $this->global_enabled;
    }

    /**
     * @return array<string,mixed> Bounded safe metadata.
     */
    public function describe(): array
    {
        return [
            'mode'           => $this->mode,
            'has_policy'     => $this->policy instanceof ShadowPolicy,
            'has_authority'  => $this->authority instanceof ShadowAuthority,
            'global_enabled' => $this->global_enabled,
        ];
    }
}
