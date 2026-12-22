<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

use Kumaro\Shield\Security\Firewall\RouteClass;

/**
 * Immutable bounded probing observation (M7.5).
 *
 * Structural counts for one actor/window/bucket: total and
 * missing/error tallies, the family-presence bitmap, elapsed
 * time, current-request context, and completeness flags. No
 * paths, values, bodies, cookies, sessions, agents, payloads,
 * or raw identity are representable — counts, bits, closed
 * tokens, and booleans only.
 */
final class ProbingObservation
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
     * @var int
     */
    private $total;

    /**
     * @var int
     */
    private $missing;

    /**
     * @var int
     */
    private $errors;

    /**
     * @var int Family-presence bitmap (0..1023).
     */
    private $bitmap;

    /**
     * @var int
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
     * @var bool
     */
    private $privileged;

    /**
     * @var bool
     */
    private $saturated;

    /**
     * @var bool
     */
    private $store_degraded;

    /**
     * @var ActorKey|null
     */
    private $actor_key;

    private function __construct(
        string $window,
        int $bucket_id,
        int $total,
        int $missing,
        int $errors,
        int $bitmap,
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
        $this->total           = $total;
        $this->missing         = $missing;
        $this->errors          = $errors;
        $this->bitmap          = $bitmap;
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
     * @param mixed $total
     * @param mixed $missing Must not exceed total.
     * @param mixed $errors Must not exceed total.
     * @param mixed $bitmap Family-presence bitmap.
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
        $total,
        $missing,
        $errors,
        $bitmap,
        $elapsed_seconds,
        $route_family,
        $authenticated,
        $privileged,
        $saturated = false,
        $store_degraded = false,
        ?ActorKey $actor_key = null
    ): self {
        if (!is_string($window) || ($window !== AbuseWindow::BURST && $window !== AbuseWindow::BEHAVIOR)) {
            throw new \InvalidArgumentException('Probing observation window must be burst or behavior.');
        }

        if (!is_int($bucket_id) || $bucket_id < 0) {
            throw new \InvalidArgumentException('Probing observation bucket id is out of range.');
        }

        if (!is_int($total) || !AbuseCounter::is_valid_value($total)) {
            throw new \InvalidArgumentException('Probing observation total is out of range.');
        }

        if (!is_int($missing) || !AbuseCounter::is_valid_value($missing)) {
            throw new \InvalidArgumentException('Probing observation missing is out of range.');
        }

        if (!is_int($errors) || !AbuseCounter::is_valid_value($errors)) {
            throw new \InvalidArgumentException('Probing observation errors is out of range.');
        }

        if ($missing > $total || $errors > $total) {
            throw new \InvalidArgumentException('Probing observation parts cannot exceed the total.');
        }

        if (!is_int($bitmap) || !ProbingDiversity::is_valid_bitmap($bitmap)) {
            throw new \InvalidArgumentException('Probing observation bitmap is out of range.');
        }

        $duration = AbuseWindow::duration($window);

        if (!is_int($elapsed_seconds) || $elapsed_seconds < 0 || $elapsed_seconds > $duration) {
            throw new \InvalidArgumentException('Probing observation elapsed time is out of range.');
        }

        return new self(
            $window,
            $bucket_id,
            $total,
            $missing,
            $errors,
            $bitmap,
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

    public function total(): int
    {
        return $this->total;
    }

    public function missing(): int
    {
        return $this->missing;
    }

    public function errors(): int
    {
        return $this->errors;
    }

    public function bitmap(): int
    {
        return $this->bitmap;
    }

    public function diversity(): int
    {
        return ProbingDiversity::popcount($this->bitmap);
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
     * Integer missing percentage (0..100) for explainability.
     * Zero total yields zero, never a division fault.
     */
    public function missing_percent(): int
    {
        if ($this->total < 1) {
            return 0;
        }

        return (int) floor($this->missing * 100 / $this->total);
    }

    /**
     * Bounded safe metadata: counts, bits, bands inputs.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'window'            => $this->window,
            'bucket_id'         => $this->bucket_id,
            'total'             => $this->total,
            'missing'           => $this->missing,
            'errors'            => $this->errors,
            'diversity'         => $this->diversity(),
            'missing_percent'   => $this->missing_percent(),
            'elapsed_seconds'   => $this->elapsed_seconds,
            'route_family'      => $this->route_family,
            'authenticated'     => $this->authenticated,
            'privileged'        => $this->privileged,
            'saturated'         => $this->saturated,
            'store_degraded'    => $this->store_degraded,
            'actor_key_present' => $this->actor_key !== null,
        ];
    }
}
