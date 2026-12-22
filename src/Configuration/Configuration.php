<?php

declare(strict_types=1);

namespace Kumaro\Shield\Configuration;

/**
 * Read-only plugin configuration boundary (M1.2 foundation).
 *
 * Future security modules retrieve configuration through this contract
 * instead of scattering raw get_option() calls. Deliberately small:
 * value access plus existence check, no mutation, no nesting syntax,
 * no encryption, no remote sources.
 */
interface Configuration
{
    /**
     * Return the stored value for $key, or $default when absent.
     *
     * A stored null is returned as null (not replaced by $default);
     * use has() to distinguish absence from an explicit null.
     *
     * @param mixed $default
     * @return mixed
     */
    public function get(string $key, $default = null);

    /**
     * Whether a value is stored for $key (even if that value is null).
     */
    public function has(string $key): bool;
}
