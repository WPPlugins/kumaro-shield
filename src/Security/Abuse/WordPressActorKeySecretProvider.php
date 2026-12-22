<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Production secret adapter (M7.2): derive M7 keying material
 * from existing installation-specific WordPress secret material.
 *
 * No new persistence is introduced. The first sufficiently
 * long (PHP string, >= 32 chars) value among the standard
 * WordPress secret keys is selected, then passed through a
 * one-way domain-separated HMAC so the WordPress key itself
 * never enters M7 derivation, memory logs, or state. Only
 * the derived material is handed to the factory, and only
 * in-process.
 *
 * Rotation semantics: if the site rotates its WordPress keys
 * (rare, manual), derived M7 keys change and prior actor
 * state orphans — which then decays to neutral by the M7.1
 * retention contract. That is the safe direction; nothing
 * is promoted, nothing is merged.
 *
 * Cloned installations sharing identical WordPress keys must
 * rotate them per standard WordPress practice; M7 additionally
 * separates sites via the site-scope provider, but shared
 * secrets across live installs are already a compromise of
 * the WordPress installation itself, not something M7 can fix.
 */
final class WordPressActorKeySecretProvider implements ActorKeySecretProvider
{
    /**
     * @var array<int,string>
     */
    private const CANDIDATE_CONSTANTS = [
        'AUTH_KEY',
        'SECURE_AUTH_KEY',
        'LOGGED_IN_KEY',
        'NONCE_KEY',
    ];

    public const MIN_KEY_LENGTH = 32;

    public const DERIVATION_DOMAIN = 'kumaro-shield|m7-actor-key-material|v1';

    public function has_secret(): bool
    {
        return $this->wordpress_key() !== null;
    }

    /**
     * @throws \RuntimeException When no suitable WordPress key exists.
     */
    public function secret(): string
    {
        $wordpress_key = $this->wordpress_key();

        if ($wordpress_key === null) {
            throw new \RuntimeException('No suitable WordPress secret material is available for M7 actor keys.');
        }

        return hash_hmac('sha256', self::DERIVATION_DOMAIN, $wordpress_key);
    }

    /**
     * @return string|null Raw WordPress key for in-process
     *     derivation only. Never returned to callers, never
     *     stored, never logged.
     */
    private function wordpress_key(): ?string
    {
        foreach (self::CANDIDATE_CONSTANTS as $constant) {
            if (!defined($constant)) {
                continue;
            }

            $value = constant($constant);

            if (is_string($value) && strlen($value) >= self::MIN_KEY_LENGTH) {
                return $value;
            }
        }

        return null;
    }
}
