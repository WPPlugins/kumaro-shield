<?php

declare(strict_types=1);

namespace Kumaro\Shield\Authorization;

/**
 * WordPress-backed authorization adapter (M1.2 foundation).
 *
 * Delegates to current_user_can() with the canonical management
 * capability. Fail-closed: outside a WordPress runtime (or without
 * the capability) the answer is always denied, never granted.
 */
final class WordPressAuthorization implements Authorization
{
    /**
     * @var callable Capability checker injected for testability.
     */
    private $checker;

    /**
     * @param callable|null $checker Receives a capability string and
     *     returns bool. Defaults to current_user_can() when available,
     *     denial otherwise.
     */
    public function __construct(?callable $checker = null)
    {
        $this->checker = $checker ?? static function (string $capability): bool {
            return function_exists('current_user_can') ? current_user_can($capability) : false;
        };
    }

    public function can_manage(): bool
    {
        return (bool) call_user_func($this->checker, Capability::MANAGE);
    }
}
