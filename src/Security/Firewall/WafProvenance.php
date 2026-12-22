<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * WAF rule provenance vocabulary (M6.3 foundation).
 *
 * Only BUILTIN is admitted in v1: builtin rules ship with the
 * plugin release, so the ruleset version is the Kumaro Shield
 * release itself and every rule is auditable in this repository.
 * REMOTE_SIGNED and ADMIN_DEFINED are reserved architectural
 * vocabulary for explicitly deferred milestones (remote feeds and
 * user-supplied patterns would import supply-chain and ReDoS
 * risk the v1 engine refuses); rule construction rejects them
 * rather than storing promises it cannot verify.
 */
final class WafProvenance
{
    public const BUILTIN       = 'builtin';
    public const REMOTE_SIGNED = 'remote_signed';
    public const ADMIN_DEFINED = 'admin_defined';

    /**
     * @throws \InvalidArgumentException On unknown provenance.
     */
    public static function assert_valid(string $provenance): void
    {
        if ($provenance !== self::BUILTIN
            && $provenance !== self::REMOTE_SIGNED
            && $provenance !== self::ADMIN_DEFINED) {
            throw new \InvalidArgumentException('Invalid WAF rule provenance.');
        }
    }
}
