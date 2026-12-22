<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

use Kumaro\Shield\Security\Firewall\RouteClass;

/**
 * Immutable bounded frequency observation (M7.4).
 *
 * The complete, minimal input to pure frequency assessment:
 * which window/bucket, how many requests, how far into the
 * bucket, in what trusted route/authentication context, and
 * how complete the underlying state is. Actor key is optional
 * and present only when orchestration binds the observation
 * to a state read — describe() reports presence, never value.
 *
 * No raw identity, paths, values, cookies, sessions, agents,
 * or payloads are representable: every field is a closed
 * token, a bounded integer, or a boolean.
 */
final class FrequencyObservation
{
    /**
     * @var string
     */
    private $window;

    /**
     * @var int
     */
    private $bucket_id;

    /**
     * @var int Saturated REQUEST_FREQUENCY count for the bucket.
     */
    private $count;

    /**
     * @var int Seconds elapsed in the bucket (0..duration).
     */
    private $elapsed_seconds;

    /**
     * @var string
     */
    private $route_family;

    /**
     * @var bool
     */
    private $authenticated;

    /**
     * @var bool Privileged context is recorded for future
     *     lockout guards; it changes interpretation only.
     */
    private $privileged;

    /**
     * @var bool
     */
    private $saturated;

    /**
     * @var bool Underlying state missing/degraded/refused.
     */
    private $store_degraded;

    /**
     * @var ActorKey|null
     */
    private $actor_key;

    private function __construct(
        string $window,
        int $bucket_id,
        int $count,
        int $elapsed_seconds,
        string $route_family,
        bool $authenticated,
        bool $privileged,
        bool $saturated,
        bool $store_degraded,
        ?ActorKey $actor_key
    ) {
        $this->window          = $window;
        $this->bucket_id       = $bucket_id;
        $this->count           = $count;
        $this->elapsed_seconds = $elapsed_seconds;
        $this->route_family    = $route_family;
        $this->authenticated   = $authenticated;
        $this->privileged      = $privileged;
        $this->saturated       = $saturated;
        $this->store_degraded  = $store_degraded;
        $this->actor_key       = $actor_key;
    }

    /**
     * @param mixed $window Burst/behavior only.
     * @param mixed $bucket_id
     * @param mixed $count Non-negative saturated count.
     * @param mixed $elapsed_seconds 0..window duration.
     * @param mixed $route_family Untrusted candidate; coerced.
     * @param mixed $authenticated
     * @param mixed $privileged
     * @param mixed $saturated
     * @param mixed $store_degraded
     * @throws \InvalidArgumentException On any out-of-contract input.
     */
    public static function create(
        $window,
        $bucket_id,
        $count,
        $elapsed_seconds,
        $route_family,
        $authenticated,
        $privileged,
        $saturated = false,
        $store_degraded = false,
        ?ActorKey $actor_key = null
    ): self {
        if (!is_string($window) || ($window !== AbuseWindow::BURST && $window !== AbuseWindow::BEHAVIOR)) {
            throw new \InvalidArgumentException('Frequency observation window must be burst or behavior.');
        }

        if (!is_int($bucket_id) || $bucket_id < 0) {
            throw new \InvalidArgumentException('Frequency observation bucket id is out of range.');
        }

        if (!is_int($count) || !AbuseCounter::is_valid_value($count)) {
            throw new \InvalidArgumentException('Frequency observation count is out of range.');
        }

        $duration = AbuseWindow::duration($window);

        if (!is_int($elapsed_seconds) || $elapsed_seconds < 0 || $elapsed_seconds > $duration) {
            throw new \InvalidArgumentException('Frequency observation elapsed time is out of range.');
        }

        return new self(
            $window,
            $bucket_id,
            $count,
            $elapsed_seconds,
            RouteClass::coerce($route_family),
            (bool) $authenticated,
            (bool) $privileged,
            (bool) $saturated,
            (bool) $store_degraded,
            $actor_key
        );
    }

    public function window(): string
    {
        return $this->window;
    }

    public function bucket_id(): int
    {
        return $this->bucket_id;
    }

    public function count(): int
    {
        return $this->count;
    }

    public function elapsed_seconds(): int
    {
        return $this->elapsed_seconds;
    }

    public function route_family(): string
    {
        return $this->route_family;
    }

    public function is_authenticated(): bool
    {
        return $this->authenticated;
    }

    public function is_privileged(): bool
    {
        return $this->privileged;
    }

    public function is_saturated(): bool
    {
        return $this->saturated;
    }

    public function is_store_degraded(): bool
    {
        return $this->store_degraded;
    }

    public function actor_key(): ?ActorKey
    {
        return $this->actor_key;
    }

    /**
     * Bounded integer requests-per-minute pace (fixed-point
     * style whole units), or null when elapsed is zero. Never
     * computed on saturated counts — callers must branch on
     * is_saturated() first, because arithmetic above the cap
     * is meaningless by definition.
     */
    public function rate_per_minute(): ?int
    {
        if ($this->elapsed_seconds < 1) {
            return null;
        }

        return (int) floor($this->count * 60 / $this->elapsed_seconds);
    }

    /**
     * Projected full-bucket count at the current integer pace,
     * or null when elapsed is zero. Recorded for
     * explainability; the assessor deliberately does NOT
     * decide on projections (thin samples are unstable —
     * only already-exceeded bands may report early).
     */
    public function projected_bucket_count(): ?int
    {
        if ($this->elapsed_seconds < 1) {
            return null;
        }

        $duration = AbuseWindow::duration($this->window);

        return (int) floor($this->count * $duration / $this->elapsed_seconds);
    }

    /**
     * Bounded safe metadata: bands inputs, never identity.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'window'            => $this->window,
            'bucket_id'         => $this->bucket_id,
            'count'             => $this->count,
            'elapsed_seconds'   => $this->elapsed_seconds,
            'rate_per_minute'   => $this->rate_per_minute(),
            'route_family'      => $this->route_family,
            'authenticated'     => $this->authenticated,
            'privileged'        => $this->privileged,
            'saturated'         => $this->saturated,
            'store_degraded'    => $this->store_degraded,
            'actor_key_present' => $this->actor_key !== null,
        ];
    }
}
