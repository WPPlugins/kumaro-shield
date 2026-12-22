<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Signature;

/**
 * Signature provenance vocabulary (M5.7 foundation).
 *
 * Only KUMARO_BUILTIN is admitted in v1: builtin signatures
 * ship with the plugin release, so the signature set version is
 * the Kumaro Shield release itself and every pattern is auditable
 * in this repository. TRUSTED_EXTERNAL and ADMIN_CUSTOM are
 * reserved vocabulary for explicitly deferred milestones (remote
 * feeds and user-supplied patterns would import ReDoS, support,
 * and supply-chain risk the v1 engine refuses); the registry
 * rejects them rather than storing promises it cannot verify.
 * UNKNOWN is never a lawful provenance for a stored signature.
 */
final class SignatureProvenance
{
    public const KUMARO_BUILTIN   = 'kumaro_builtin';
    public const TRUSTED_EXTERNAL = 'trusted_external';
    public const ADMIN_CUSTOM     = 'admin_custom';
    public const UNKNOWN          = 'unknown';

    /**
     * @throws \InvalidArgumentException On unknown provenance.
     */
    public static function assert_valid(string $provenance): void
    {
        if ($provenance !== self::KUMARO_BUILTIN
            && $provenance !== self::TRUSTED_EXTERNAL
            && $provenance !== self::ADMIN_CUSTOM
            && $provenance !== self::UNKNOWN) {
            throw new \InvalidArgumentException('Invalid signature provenance.');
        }
    }
}
