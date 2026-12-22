<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseRuntime;

/**
 * Immutable monitor-mode runtime outcome (M7.8).
 *
 * Describes what one bounded observation decided and what it
 * cost, without carrying evidence itself. There is no action
 * field: monitor-only composition has exactly one mode, so an
 * action enum would imply a choice that must never exist.
 */
final class AbuseRuntimeResult
{
    /**
     * @var bool True when the request resolved to a known actor.
     */
    private $actor_known;

    /**
     * @var string Closed outcome class for this request.
     */
    private $outcome;

    /**
     * @var string Closed route family for this request.
     */
    private $route;

    /**
     * @var string Closed automation class (or insufficient_evidence).
     */
    private $classification;

    /**
     * @var string Closed risk band (neutral|watch|elevated|high).
     */
    private $risk_band;

    /**
     * @var int Combined risk score (0..100).
     */
    private $risk_score;

    /**
     * @var int M7 store reads performed (snapshots + counts).
     */
    private $store_reads;

    /**
     * @var int M7 store writes performed (increments + CAS + prunes).
     */
    private $store_writes;

    /**
     * @var int M7 telemetry rows dispatched (0|1 by the event cap).
     */
    private $events_dispatched;

    /**
     * @var string|null Dispatched event type, or null when quiet.
     */
    private $event_type;

    /**
     * @var bool True when telemetry was meaningful but dispatch failed.
     */
    private $telemetry_failed;

    private function __construct(
        bool $actor_known,
        string $outcome,
        string $route,
        string $classification,
        string $risk_band,
        int $risk_score,
        int $store_reads,
        int $store_writes,
        int $events_dispatched,
        ?string $event_type,
        bool $telemetry_failed
    ) {
        $this->actor_known       = $actor_known;
        $this->outcome           = $outcome;
        $this->route             = $route;
        $this->classification    = $classification;
        $this->risk_band         = $risk_band;
        $this->risk_score        = $risk_score;
        $this->store_reads       = $store_reads;
        $this->store_writes      = $store_writes;
        $this->events_dispatched = $events_dispatched;
        $this->event_type        = $event_type;
        $this->telemetry_failed  = $telemetry_failed;
    }

    /**
     * @param mixed $outcome Closed outcome class.
     * @param mixed $route Closed route family.
     * @param mixed $classification Closed automation class.
     * @param mixed $risk_band Closed risk band.
     * @throws \InvalidArgumentException On malformed results.
     */
    public static function create(
        bool $actor_known,
        $outcome,
        $route,
        $classification,
        $risk_band,
        int $risk_score,
        int $store_reads,
        int $store_writes,
        int $events_dispatched,
        ?string $event_type,
        bool $telemetry_failed
    ): self {
        if (!is_string($outcome) || !\Kumaro\Shield\Security\Abuse\OutcomeClass::is_valid($outcome)) {
            throw new \InvalidArgumentException('Abuse runtime result outcome is not recognized.');
        }

        if (!is_string($route) || !\Kumaro\Shield\Security\Firewall\RouteClass::is_valid($route)) {
            throw new \InvalidArgumentException('Abuse runtime result route is not recognized.');
        }

        if (!is_string($classification)
            || !in_array($classification, \Kumaro\Shield\Security\Abuse\AutomationClassification::all(), true)) {
            throw new \InvalidArgumentException('Abuse runtime result classification is not recognized.');
        }

        if (!is_string($risk_band)
            || !in_array($risk_band, [
                \Kumaro\Shield\Security\Abuse\RiskModel::BAND_NEUTRAL,
                \Kumaro\Shield\Security\Abuse\RiskModel::BAND_WATCH,
                \Kumaro\Shield\Security\Abuse\RiskModel::BAND_ELEVATED,
                \Kumaro\Shield\Security\Abuse\RiskModel::BAND_HIGH,
            ], true)) {
            throw new \InvalidArgumentException('Abuse runtime result risk band is not recognized.');
        }

        if ($risk_score < 0 || $risk_score > \Kumaro\Shield\Security\Abuse\RiskModel::MAX_SCORE) {
            throw new \InvalidArgumentException('Abuse runtime result risk score is out of range.');
        }

        if ($store_reads < 0 || $store_writes < 0) {
            throw new \InvalidArgumentException('Abuse runtime result store budgets must not be negative.');
        }

        if ($events_dispatched !== 0 && $events_dispatched !== 1) {
            throw new \InvalidArgumentException('Abuse runtime result event count must be 0 or 1.');
        }

        if ($event_type !== null && !AbuseEventTypes::is_valid($event_type)) {
            throw new \InvalidArgumentException('Abuse runtime result event type is not recognized.');
        }

        if ($events_dispatched === 0 && $event_type !== null && !$telemetry_failed) {
            throw new \InvalidArgumentException('Abuse runtime result must not name an event it did not dispatch.');
        }

        if ($events_dispatched === 1 && $event_type === null) {
            throw new \InvalidArgumentException('Abuse runtime result must name the event it dispatched.');
        }

        return new self(
            $actor_known,
            $outcome,
            $route,
            $classification,
            $risk_band,
            $risk_score,
            $store_reads,
            $store_writes,
            $events_dispatched,
            $events_dispatched === 1 ? $event_type : null,
            $telemetry_failed
        );
    }

    /**
     * Quiet fail-open result: unknown actors, skewed clocks, and
     * unexpected failures all land here — zero ops, zero events,
     * neutral intelligence.
     *
     * @param mixed $outcome
     * @param mixed $route
     */
    public static function quiet($outcome, $route): self
    {
        $safe_outcome = is_string($outcome) && \Kumaro\Shield\Security\Abuse\OutcomeClass::is_valid($outcome)
            ? $outcome
            : \Kumaro\Shield\Security\Abuse\OutcomeClass::UNKNOWN;

        $safe_route = is_string($route) && \Kumaro\Shield\Security\Firewall\RouteClass::is_valid($route)
            ? $route
            : \Kumaro\Shield\Security\Firewall\RouteClass::OTHER;

        return new self(
            false,
            $safe_outcome,
            $safe_route,
            \Kumaro\Shield\Security\Abuse\AutomationClassification::INSUFFICIENT_EVIDENCE,
            \Kumaro\Shield\Security\Abuse\RiskModel::BAND_NEUTRAL,
            0,
            0,
            0,
            0,
            null,
            false
        );
    }

    public function is_actor_known(): bool
    {
        return $this->actor_known;
    }

    public function outcome(): string
    {
        return $this->outcome;
    }

    public function route(): string
    {
        return $this->route;
    }

    public function classification(): string
    {
        return $this->classification;
    }

    public function risk_band(): string
    {
        return $this->risk_band;
    }

    public function risk_score(): int
    {
        return $this->risk_score;
    }

    public function store_reads(): int
    {
        return $this->store_reads;
    }

    public function store_writes(): int
    {
        return $this->store_writes;
    }

    public function store_operations(): int
    {
        return $this->store_reads + $this->store_writes;
    }

    public function events_dispatched(): int
    {
        return $this->events_dispatched;
    }

    public function event_type(): ?string
    {
        return $this->event_type;
    }

    public function telemetry_failed(): bool
    {
        return $this->telemetry_failed;
    }

    /**
     * Bounded safe metadata: bands, counts, flags. No actor key,
     * no address, no payload exists here to leak.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'actor_known'      => $this->actor_known,
            'outcome'          => $this->outcome,
            'route'            => $this->route,
            'classification'   => $this->classification,
            'risk_band'        => $this->risk_band,
            'risk_score'       => $this->risk_score,
            'store_reads'      => $this->store_reads,
            'store_writes'     => $this->store_writes,
            'events_dispatched' => $this->events_dispatched,
            'event_type'       => $this->event_type,
            'telemetry_failed' => $this->telemetry_failed,
        ];
    }
}
