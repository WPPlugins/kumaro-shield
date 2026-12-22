<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Component;

/**
 * One installed component as reported by trusted WordPress runtime
 * inventory (M5.5 foundation).
 *
 * Pure value: identity (best-available metadata), the component's
 * absolute location AS REPORTED (unresolved — resolving and
 * proving it is the evaluator's per-read job, never this record's
 * promise), the scope kind (directory or single file), activation
 * state, and the update-system slug when one is known.
 *
 * Activation is recorded because operators ask for it, never
 * trusted: inactive plugins and themes stay in integrity scope
 * (activation status is not trust, deactivation is not removal).
 * The absolute path is composition data for the current session
 * only — never persisted, never sent anywhere, never displayed
 * raw to administrators.
 */
final class DiscoveredComponent
{
    public const SCOPE_DIRECTORY = 'directory';
    public const SCOPE_FILE      = 'file';

    public const MAX_PATH_LENGTH = 4096;

    /**
     * @var ComponentIdentity
     */
    private $identity;

    /**
     * @var string Absolute location as reported by inventory.
     */
    private $absolute_path;

    /**
     * @var string SCOPE_*.
     */
    private $scope;

    /**
     * @var bool
     */
    private $active;

    /**
     * @var string|null Update-system slug, when known.
     */
    private $update_slug;

    private function __construct(
        ComponentIdentity $identity,
        string $absolute_path,
        string $scope,
        bool $active,
        ?string $update_slug
    ) {
        $this->identity      = $identity;
        $this->absolute_path = $absolute_path;
        $this->scope         = $scope;
        $this->active        = $active;
        $this->update_slug   = $update_slug;
    }

    /**
     * @throws \InvalidArgumentException On malformed discovery data.
     */
    public static function create(
        ComponentIdentity $identity,
        string $absolute_path,
        string $scope,
        bool $active,
        ?string $update_slug = null
    ): self {
        if ($scope !== self::SCOPE_DIRECTORY && $scope !== self::SCOPE_FILE) {
            throw new \InvalidArgumentException('Invalid component scope.');
        }

        if ($absolute_path === ''
            || strlen($absolute_path) > self::MAX_PATH_LENGTH
            || strpos($absolute_path, "\0") !== false) {
            throw new \InvalidArgumentException('Discovered component path out of bounds.');
        }

        if ($update_slug !== null
            && ($update_slug === ''
                || strlen($update_slug) > ComponentIdentity::MAX_SLUG_LENGTH
                || strpos($update_slug, "\0") !== false)) {
            throw new \InvalidArgumentException('Update slug out of bounds.');
        }

        return new self($identity, $absolute_path, $scope, $active, $update_slug);
    }

    public function identity(): ComponentIdentity
    {
        return $this->identity;
    }

    public function absolute_path(): string
    {
        return $this->absolute_path;
    }

    public function scope(): string
    {
        return $this->scope;
    }

    public function is_active(): bool
    {
        return $this->active;
    }

    public function update_slug(): ?string
    {
        return $this->update_slug;
    }
}
