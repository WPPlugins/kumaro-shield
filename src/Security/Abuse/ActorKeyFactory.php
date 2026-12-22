<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Deterministic actor-key derivation service (M7.2).
 *
 * Construction: HMAC-SHA256(site_secret, "m7|v{version}|"
 * . site_scope . "|" . canonical_address), hex-encoded and
 * truncated to 32 characters (128 bits). A raw unkeyed hash
 * of the small IP space would be reversible by enumeration;
 * the keyed HMAC with installation-specific secret is not.
 *
 * Pure except for the two injected providers: no WordPress
 * global reads, no cookies, no sessions, no User-Agent, no
 * fingerprinting, no user IDs inside derivation.
 * Authentication context modifies interpretation later and
 * independently — never the key.
 *
 * Unknown actors yield null: there is no key, no shared
 * "unknown"/"0.0.0.0"/"anonymous" aggregation bucket, and
 * therefore no block or reputation authority (there is no
 * authority anywhere in M7.2 at all).
 */
final class ActorKeyFactory
{
    /**
     * @var ActorKeySecretProvider
     */
    private $secret_provider;

    /**
     * @var ActorSiteScopeProvider
     */
    private $scope_provider;

    /**
     * @var int
     */
    private $version;

    /**
     * @throws \InvalidArgumentException When the version is unsupported.
     */
    public function __construct(
        ActorKeySecretProvider $secret_provider,
        ActorSiteScopeProvider $scope_provider,
        int $version = ActorKey::VERSION
    ) {
        if ($version !== ActorKey::VERSION) {
            throw new \InvalidArgumentException('Actor key derivation version is not supported.');
        }

        $this->secret_provider = $secret_provider;
        $this->scope_provider  = $scope_provider;
        $this->version         = $version;
    }

    public function version(): int
    {
        return $this->version;
    }

    /**
     * Derive the actor key, or null for unknown actors.
     *
     * @throws \RuntimeException When secret material is unavailable.
     */
    public function derive(ActorIdentity $identity): ?ActorKey
    {
        if (!$identity->is_known()) {
            return null;
        }

        $address = $identity->canonical_network_address();

        if (!is_string($address) || $address === '') {
            return null;
        }

        $secret = $this->secret_provider->secret();
        $scope  = $this->scope_provider->site_scope();

        if ($secret === '') {
            throw new \RuntimeException('Actor key derivation secret is not available.');
        }

        if (!WordPressActorSiteScopeProvider::is_valid_scope($scope)) {
            throw new \InvalidArgumentException('Actor key site scope is malformed.');
        }

        $domain  = 'm7|v' . $this->version . '|';
        $message = $domain . $scope . '|' . $address;
        $digest  = hash_hmac('sha256', $message, $secret);

        return ActorKey::from_string(substr($digest, 0, ActorKey::KEY_LENGTH), $this->version);
    }
}
