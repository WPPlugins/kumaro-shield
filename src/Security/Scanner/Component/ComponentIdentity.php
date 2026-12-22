<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Component;

/**
 * Bounded immutable component identity (M5.5 foundation).
 *
 * Names one installed component release: its kind, its
 * WordPress.org slug (when known), its installed version, and its
 * install entrypoint (plugin basename such as `akismet/akismet.php`
 * or `hello.php`; theme stylesheet directory name). Identity is
 * best-available metadata, never proof: the version header may
 * itself be modified, so reference lookups bind slug AND version
 * exactly, and uncertain slugs never reach the network.
 *
 * Slug binding rule: the directory-derived slug is the documented
 * WP-CLI-compatible convention, but it is only lookup authority
 * when corroborated by update metadata (source UPDATE_METADATA) or
 * uncontradicted (source DIRECTORY). When update metadata names a
 * different slug for the same entry, discovery marks the identity
 * UNCERTAIN instead of substituting silently — and an uncertain
 * slug yields IDENTITY_UNCERTAIN, never an HTTP request, never a
 * guessed verification.
 *
 * Raw filesystem paths are never authority: entry is a bounded
 * relative install name, resolved against server-known roots by
 * the discovery adapter.
 */
final class ComponentIdentity
{
    public const SLUG_FROM_DIRECTORY       = 'directory';
    public const SLUG_FROM_UPDATE_METADATA = 'update_metadata';
    public const SLUG_UNCERTAIN            = 'uncertain';

    public const MAX_SLUG_LENGTH   = 100;
    public const MAX_VERSION_LENGTH = 32;
    public const MAX_ENTRY_LENGTH  = 256;

    /**
     * @var string
     */
    private $type;

    /**
     * @var string Best-effort slug (empty only when uncertain).
     */
    private $slug;

    /**
     * @var string Installed version (empty when unreadable).
     */
    private $version;

    /**
     * @var string Plugin basename or theme stylesheet.
     */
    private $entry;

    /**
     * @var string SLUG_*.
     */
    private $slug_source;

    private function __construct(string $type, string $slug, string $version, string $entry, string $slug_source)
    {
        $this->type        = $type;
        $this->slug        = $slug;
        $this->version     = $version;
        $this->entry       = $entry;
        $this->slug_source = $slug_source;
    }

    /**
     * @throws \InvalidArgumentException On malformed identity.
     */
    public static function create(string $type, string $slug, string $version, string $entry, string $slug_source): self
    {
        ComponentType::assert_valid($type);

        if ($slug_source !== self::SLUG_FROM_DIRECTORY
            && $slug_source !== self::SLUG_FROM_UPDATE_METADATA
            && $slug_source !== self::SLUG_UNCERTAIN) {
            throw new \InvalidArgumentException('Invalid slug source.');
        }

        if ($slug_source === self::SLUG_UNCERTAIN) {
            // Uncertain slugs are never lookup authority: accept any
            // bounded label (including empty) but never validate it
            // as an org slug.
            if (strlen($slug) > self::MAX_SLUG_LENGTH || strpos($slug, "\0") !== false) {
                throw new \InvalidArgumentException('Uncertain slug label out of bounds.');
            }
        } elseif (!self::is_valid_slug($slug)) {
            throw new \InvalidArgumentException('Invalid component slug.');
        }

        if ($version !== '' && !self::is_valid_version($version)) {
            throw new \InvalidArgumentException('Invalid component version.');
        }

        if ($entry === ''
            || strlen($entry) > self::MAX_ENTRY_LENGTH
            || strpos($entry, "\0") !== false
            || strpos($entry, '..') !== false
            || strpos($entry, '\\') !== false
            || $entry[0] === '/') {
            throw new \InvalidArgumentException('Invalid component entry.');
        }

        return new self($type, $slug, $version, $entry, $slug_source);
    }

    /**
     * WordPress.org slug shape: lowercase alnum plus dashes, the
     * directory-naming policy of the plugin and theme directories.
     * Anything else (uppercase, underscores, dots, traversal) is
     * not an org slug and must not become URL path authority.
     */
    public static function is_valid_slug(string $slug): bool
    {
        if ($slug === '' || strlen($slug) > self::MAX_SLUG_LENGTH || strpos($slug, "\0") !== false) {
            return false;
        }

        return preg_match('/^[a-z0-9][a-z0-9-]{0,99}$/', $slug) === 1;
    }

    /**
     * Installed version shape: bounded, URL-path-safe, free of
     * traversal and query/fragment characters. Deliberately
     * generous inside that envelope (`1.2.3`, `1.0-dev`,
     * `2.0-beta1`) because version headers are free text — but a
     * version that cannot be shaped safely can never bind a remote
     * reference, so it fails here instead of at the network.
     */
    public static function is_valid_version(string $version): bool
    {
        if ($version === '' || strlen($version) > self::MAX_VERSION_LENGTH || strpos($version, "\0") !== false) {
            return false;
        }

        if (strpos($version, '..') !== false || strpos($version, '/') !== false) {
            return false;
        }

        return preg_match('/^[A-Za-z0-9][A-Za-z0-9._+\-]{0,31}$/', $version) === 1;
    }

    /**
     * Whether this identity may address a remote reference at all:
     * authoritative slug AND known version. Anything else is
     * IDENTITY_UNCERTAIN before any HTTP happens.
     */
    public function can_bind_reference(): bool
    {
        return $this->slug_source !== self::SLUG_UNCERTAIN && $this->slug !== '' && $this->version !== '';
    }

    public function type(): string
    {
        return $this->type;
    }

    public function slug(): string
    {
        return $this->slug;
    }

    public function version(): string
    {
        return $this->version;
    }

    public function entry(): string
    {
        return $this->entry;
    }

    public function slug_source(): string
    {
        return $this->slug_source;
    }

    public function equals(ComponentIdentity $other): bool
    {
        return $this->type === $other->type
            && $this->slug === $other->slug
            && $this->version === $other->version
            && $this->entry === $other->entry
            && $this->slug_source === $other->slug_source;
    }

    /**
     * Session memo/dedup key. Fields are pre-validated, so the
     * separator cannot collide with legal values.
     */
    public function cache_key(): string
    {
        return $this->type . '|' . $this->slug_source . '|' . $this->slug . '|' . $this->version . '|' . $this->entry;
    }
}
