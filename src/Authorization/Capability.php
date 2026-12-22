<?php

declare(strict_types=1);

namespace Kumaro\Shield\Authorization;

/**
 * Canonical Kumaro Shield capability concept (M1.2 foundation).
 *
 * Feature code must reference Capability::MANAGE instead of hard-coding
 * raw capability strings. It currently maps to the built-in WordPress
 * `manage_options` capability: no custom roles are created, no role
 * mutation occurs, and no multisite logic is introduced in M1.2.
 *
 * A future dedicated capability can replace the constant value without
 * requiring feature-module rewrites.
 */
final class Capability
{
    /**
     * Capability required for privileged Kumaro Shield management actions.
     */
    public const MANAGE = 'manage_options';
}
