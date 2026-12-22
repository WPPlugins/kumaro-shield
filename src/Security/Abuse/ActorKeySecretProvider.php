<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Narrow secret-source contract for actor-key derivation (M7.2).
 *
 * The provider boundary keeps core derivation pure and
 * independently testable: ActorKeyFactory receives keying
 * material as a plain string and never reads WordPress
 * globals itself. The returned secret is same-process
 * keying material only — never telemetry, state, logs,
 * or exception content.
 */
interface ActorKeySecretProvider
{
    /**
     * Installation-specific non-public keying material.
     *
     * @throws \RuntimeException When no suitable material exists.
     */
    public function secret(): string;

    /**
     * Whether suitable material is currently available, so
     * composition can degrade (M7 state disabled) instead
     * of failing on the request path.
     */
    public function has_secret(): bool;
}
