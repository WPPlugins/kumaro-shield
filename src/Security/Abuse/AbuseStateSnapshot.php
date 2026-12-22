<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

/**
 * Immutable bounded behavioral state snapshot (M7.2).
 *
 * The record shape future store implementations (M7.3) will
 * persist: one actor, one window, one bucket, a closed set
 * of saturating counters, absolute first/last/expiry times,
 * a store-managed revision for compare-and-swap, and the
 * state/classifier version lineage.
 *
 * Deliberately no reputation field: reputation is a later
 * milestone's derived output, and this contract must not
 * prevent future decay (§57) — absolute expiry plus
 * version lineage is exactly what decay needs.
 *
 * Keys are actor keys and bucket ids only. Raw IPs are
 * unrepresentable: the constructor accepts ActorKey objects,
 * never address strings.
 */
final class AbuseStateSnapshot
{
    /**
     * @var ActorKey
     */
    private $actor_key;

    /**
     * @var string
     */
    private $window;

    /**
     * @var int
     */
    private $bucket_id;

    /**
     * @var array<string,int> Closed counter name => saturated value.
     */
    private $counters;

    /**
     * @var int
     */
    private $first_seen;

    /**
     * @var int
     */
    private $last_seen;

    /**
     * @var int Absolute expiry (UTC seconds). Records at or past
     *     expiry are dead: never read, never extended, pruned.
     */
    private $expiry;

    /**
     * @var int Store-managed mutation generation for CAS.
     */
    private $revision;

    /**
     * @var int
     */
    private $state_version;

    /**
     * @var int
     */
    private $classifier_version;

    /**
     * @param array<string,int> $counters
     */
    private function __construct(
        ActorKey $actor_key,
        string $window,
        int $bucket_id,
        array $counters,
        int $first_seen,
        int $last_seen,
        int $expiry,
        int $revision,
        int $state_version,
        int $classifier_version
    ) {
        $this->actor_key          = $actor_key;
        $this->window             = $window;
        $this->bucket_id          = $bucket_id;
        $this->counters           = $counters;
        $this->first_seen         = $first_seen;
        $this->last_seen          = $last_seen;
        $this->expiry             = $expiry;
        $this->revision           = $revision;
        $this->state_version      = $state_version;
        $this->classifier_version = $classifier_version;
    }

    /**
     * @param mixed $window
     * @param mixed $bucket_id
     * @param mixed $counters Map of closed counter name => int value.
     * @param mixed $first_seen
     * @param mixed $last_seen
     * @param mixed $expiry
     * @param mixed $revision
     * @param mixed $state_version
     * @param mixed $classifier_version
     * @throws \InvalidArgumentException On any out-of-contract input.
     */
    public static function create(
        ActorKey $actor_key,
        $window,
        $bucket_id,
        $counters,
        $first_seen,
        $last_seen,
        $expiry,
        $revision = 0,
        $state_version = AbuseVersions::STATE_VERSION,
        $classifier_version = AbuseVersions::CLASSIFIER_VERSION
    ): self {
        if (!is_string($window) || !AbuseWindow::is_valid($window)) {
            throw new \InvalidArgumentException('Abuse state window is not recognized.');
        }

        if (!is_int($bucket_id) || $bucket_id < 0) {
            throw new \InvalidArgumentException('Abuse state bucket id is out of range.');
        }

        if (!is_array($counters)) {
            throw new \InvalidArgumentException('Abuse state counters must be an array.');
        }

        $validated = [];

        foreach ($counters as $name => $value) {
            if (!is_string($name) || !AbuseSignalCode::is_valid($name)) {
                throw new \InvalidArgumentException('Abuse state counter name is not recognized.');
            }

            if (!is_int($value) || !AbuseCounter::is_valid_value($value)) {
                throw new \InvalidArgumentException('Abuse state counter value is out of range.');
            }

            $validated[$name] = $value;
        }

        if (!is_int($first_seen) || !is_int($last_seen) || !is_int($expiry)) {
            throw new \InvalidArgumentException('Abuse state times must be integers.');
        }

        AbuseWindow::assert_sane_timestamp($first_seen);
        AbuseWindow::assert_sane_timestamp($last_seen);
        AbuseWindow::assert_sane_timestamp($expiry);

        if ($first_seen > $last_seen) {
            throw new \InvalidArgumentException('Abuse state first seen cannot follow last seen.');
        }

        if ($expiry <= 0 || $expiry <= $last_seen) {
            throw new \InvalidArgumentException('Abuse state expiry must extend past the observed range.');
        }

        if (!is_int($revision) || $revision < 0) {
            throw new \InvalidArgumentException('Abuse state revision is out of range.');
        }

        if ($state_version !== AbuseVersions::STATE_VERSION) {
            throw new \InvalidArgumentException('Abuse state version is not supported.');
        }

        if ($classifier_version !== AbuseVersions::CLASSIFIER_VERSION) {
            throw new \InvalidArgumentException('Abuse classifier version is not supported.');
        }

        return new self(
            $actor_key,
            $window,
            $bucket_id,
            $validated,
            $first_seen,
            $last_seen,
            $expiry,
            $revision,
            $state_version,
            $classifier_version
        );
    }

    public function actor_key(): ActorKey
    {
        return $this->actor_key;
    }

    public function window(): string
    {
        return $this->window;
    }

    public function bucket_id(): int
    {
        return $this->bucket_id;
    }

    /**
     * @return array<string,int> Defensive copy.
     */
    public function counters(): array
    {
        $copy = [];

        foreach ($this->counters as $name => $value) {
            $copy[$name] = $value;
        }

        return $copy;
    }

    public function counter_value(string $name): int
    {
        return isset($this->counters[$name]) ? $this->counters[$name] : 0;
    }

    public function first_seen(): int
    {
        return $this->first_seen;
    }

    public function last_seen(): int
    {
        return $this->last_seen;
    }

    public function expiry(): int
    {
        return $this->expiry;
    }

    public function is_expired(int $now): bool
    {
        return $now >= $this->expiry;
    }

    public function revision(): int
    {
        return $this->revision;
    }

    public function state_version(): int
    {
        return $this->state_version;
    }

    public function classifier_version(): int
    {
        return $this->classifier_version;
    }

    /**
     * Bounded record metadata: actor key value (the state
     * address — pseudonymous by derivation), bucket, counter
     * names with values, times, lineage. No addresses, no
     * payload, no secrets exist anywhere in this object.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'actor_key'          => $this->actor_key->value(),
            'window'             => $this->window,
            'bucket_id'          => $this->bucket_id,
            'counters'           => $this->counters(),
            'first_seen'         => $this->first_seen,
            'last_seen'          => $this->last_seen,
            'expiry'             => $this->expiry,
            'revision'           => $this->revision,
            'state_version'      => $this->state_version,
            'classifier_version' => $this->classifier_version,
        ];
    }
}
