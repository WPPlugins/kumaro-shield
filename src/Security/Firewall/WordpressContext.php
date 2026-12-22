<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Bounded WordPress authentication context (M6.2).
 *
 * Authenticated yes/no, coarse role band, numeric site id. No
 * usernames, emails, display names, or capability arrays — those
 * stay with WordPress and never enter firewall evidence.
 */
final class WordpressContext
{
    /**
     * @var bool
     */
    private $authenticated;

    /**
     * @var string
     */
    private $role_class;

    /**
     * @var int
     */
    private $site_id;

    private function __construct(bool $authenticated, string $role_class, int $site_id)
    {
        $this->authenticated = $authenticated;
        $this->role_class    = $role_class;
        $this->site_id       = $site_id;
    }

    public static function anonymous(int $site_id = 0): self
    {
        return new self(false, RoleClass::ANONYMOUS, $site_id < 0 ? 0 : $site_id);
    }

    /**
     * @param mixed $authenticated
     * @param mixed $role_class
     * @param mixed $site_id
     */
    public static function from_scalars($authenticated, $role_class, $site_id): self
    {
        $is_authenticated = $authenticated === true;
        $site             = is_int($site_id) && $site_id >= 0 ? $site_id : 0;

        if (!$is_authenticated) {
            return new self(false, RoleClass::ANONYMOUS, $site);
        }

        $band = is_string($role_class) && RoleClass::is_valid($role_class)
            ? $role_class
            : RoleClass::OTHER_AUTHENTICATED;

        if ($band === RoleClass::ANONYMOUS) {
            $band = RoleClass::OTHER_AUTHENTICATED;
        }

        return new self(true, $band, $site);
    }

    public function is_authenticated(): bool
    {
        return $this->authenticated;
    }

    public function role_class(): string
    {
        return $this->role_class;
    }

    public function site_id(): int
    {
        return $this->site_id;
    }
}
