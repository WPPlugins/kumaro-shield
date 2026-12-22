<?php

declare(strict_types=1);

namespace Kumaro\Shield\Authorization;

/**
 * Central authorization boundary (M1.2 foundation).
 *
 * Any future privileged Kumaro Shield action must consult this
 * contract instead of scattering current_user_can() calls. M1.2
 * establishes the contract only: there are no REST routes, AJAX
 * actions, or form submissions yet, so no nonce handling is added
 * (authorization and CSRF protection stay distinct concerns).
 */
interface Authorization
{
    /**
     * Whether the current actor may perform privileged Kumaro Shield
     * management actions (see Capability::MANAGE).
     */
    public function can_manage(): bool;
}
