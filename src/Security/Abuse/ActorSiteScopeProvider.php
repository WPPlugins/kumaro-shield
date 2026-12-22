<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Narrow site-scope contract for actor-key derivation (M7.2).
 *
 * Scope binds a derived key to one site so two installations
 * sharing keying material still derive different actor keys
 * per site. Domain logic receives the scope as a plain string;
 * no hidden globals inside derivation.
 */
interface ActorSiteScopeProvider
{
    /**
     * Deterministic bounded scope string, e.g. "site:0:1a2b3c4d".
     */
    public function site_scope(): string;
}
