<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Reference;

/**
 * Bounded WordPress core identity: version + locale (M5.4).
 *
 * The checksum authority binds both (OBSERVED: locale-specific
 * files such as version.php differ per locale; a ja manifest
 * mismatches en_US files). Identity comes from trusted
 * WordPress/runtime composition — never request data — and is
 * validated fail-closed: version is metadata, never a URL fragment
 * to concatenate unsafely (the provider encodes it regardless).
 */
final class WordPressCoreIdentity
{
    /**
     * @var string
     */
    private $version;

    /**
     * @var string
     */
    private $locale;

    private function __construct(string $version, string $locale)
    {
        $this->version = $version;
        $this->locale  = $locale;
    }

    /**
     * @throws \InvalidArgumentException On malformed identity.
     */
    public static function create(string $version, string $locale): self
    {
        if (!self::is_valid_version($version)) {
            throw new \InvalidArgumentException('Invalid WordPress version.');
        }

        if (!self::is_valid_locale($locale)) {
            throw new \InvalidArgumentException('Invalid WordPress locale.');
        }

        return new self($version, $locale);
    }

    /**
     * WordPress release scheme: X.Y[.Z][-prerelease]. Bounded,
     * NUL-free, and free of traversal/URL shapes by construction.
     */
    public static function is_valid_version(string $version): bool
    {
        if ($version === '' || strlen($version) > 32 || strpos($version, "\0") !== false) {
            return false;
        }

        return preg_match('/^\d{1,3}\.\d{1,3}(\.\d{1,3})?(-[A-Za-z0-9][A-Za-z0-9.-]{0,19})?$/', $version) === 1;
    }

    /**
     * WordPress locale slugs (en_US, ja, si_LK, art_xpirate, …).
     * Best-effort bounded shape — unknown future locales fail closed
     * here rather than reaching the network, and the service itself
     * answers UNSUPPORTED for slugs it does not know.
     */
    public static function is_valid_locale(string $locale): bool
    {
        if ($locale === '' || strlen($locale) > 24 || strpos($locale, "\0") !== false) {
            return false;
        }

        return preg_match('/^[A-Za-z]{2,4}(_[A-Za-z]{2,8})?$/', $locale) === 1;
    }

    public function version(): string
    {
        return $this->version;
    }

    public function locale(): string
    {
        return $this->locale;
    }

    public function equals(WordPressCoreIdentity $other): bool
    {
        return $this->version === $other->version && $this->locale === $other->locale;
    }

    /**
     * Cache/memo key. Version and locale are pre-validated, so the
     * separator cannot collide with legal values.
     */
    public function cache_key(): string
    {
        return $this->version . '|' . $this->locale;
    }
}
