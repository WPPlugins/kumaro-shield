<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Abuse;

use Kumaro\Shield\Security\Firewall\RequestMethod;
use Kumaro\Shield\Security\Firewall\RouteClass;

/**
 * Immutable bounded behavioral observation (M7.2).
 *
 * The minimal structural request context future classifiers
 * need — and nothing else. Route family and method reuse the
 * established M6 vocabularies (no conflicting
 * classification); authentication and privilege are booleans
 * (no usernames, no user IDs); M6/M3 evidence enters only as
 * bounded summaries (presence flags, severities,
 * confidences, closed category identifiers).
 *
 * Structural impossibility of payload leaks: every field is
 * drawn from a closed set or a fixed-shape summary, so raw
 * paths, query/POST/JSON values, bodies, cookies,
 * Authorization, passwords, tokens, and full user agents
 * are unrepresentable — not merely omitted.
 */
final class AbuseObservation
{
    public const SEVERITY_LOW    = 'low';
    public const SEVERITY_MEDIUM = 'medium';
    public const SEVERITY_HIGH   = 'high';

    public const CONFIDENCE_LOW    = 'low';
    public const CONFIDENCE_MEDIUM = 'medium';
    public const CONFIDENCE_HIGH   = 'high';

    public const MAX_CATEGORIES = 8;

    /**
     * @var ActorKey|null
     */
    private $actor_key;

    /**
     * @var int
     */
    private $timestamp;

    /**
     * @var string
     */
    private $route_family;

    /**
     * @var string
     */
    private $method;

    /**
     * @var bool
     */
    private $authenticated;

    /**
     * @var bool
     */
    private $privileged;

    /**
     * @var array{observation_present:bool,highest_severity:string|null,highest_confidence:string|null,categories:array<int,string>}|null Validated M6 summary or null.
     */
    private $m6_summary;

    /**
     * @var array{auth_failure_observed:bool}|null Validated M3 summary or null.
     */
    private $m3_summary;

    /**
     * @param array{observation_present:bool,highest_severity:string|null,highest_confidence:string|null,categories:array<int,string>}|null $m6_summary
     * @param array{auth_failure_observed:bool}|null $m3_summary
     */
    private function __construct(
        ?ActorKey $actor_key,
        int $timestamp,
        string $route_family,
        string $method,
        bool $authenticated,
        bool $privileged,
        ?array $m6_summary,
        ?array $m3_summary
    ) {
        $this->actor_key     = $actor_key;
        $this->timestamp     = $timestamp;
        $this->route_family  = $route_family;
        $this->method        = $method;
        $this->authenticated = $authenticated;
        $this->privileged    = $privileged;
        $this->m6_summary    = $m6_summary;
        $this->m3_summary    = $m3_summary;
    }

    /**
     * @param mixed $timestamp
     * @param mixed $route_family Untrusted candidate; coerced to OTHER.
     * @param mixed $method Untrusted candidate; normalized to closed token.
     * @param mixed $authenticated
     * @param mixed $privileged
     * @param mixed $m6_summary
     * @param mixed $m3_summary
     * @throws \InvalidArgumentException On any out-of-contract input.
     */
    public static function create(
        ?ActorKey $actor_key,
        $timestamp,
        $route_family,
        $method,
        $authenticated,
        $privileged,
        $m6_summary = null,
        $m3_summary = null
    ): self {
        if (!is_int($timestamp)) {
            throw new \InvalidArgumentException('Abuse observation timestamp must be an integer.');
        }

        AbuseWindow::assert_sane_timestamp($timestamp);

        return new self(
            $actor_key,
            $timestamp,
            RouteClass::coerce($route_family),
            RequestMethod::from_raw($method)->value(),
            (bool) $authenticated,
            (bool) $privileged,
            self::validate_m6_summary($m6_summary),
            self::validate_m3_summary($m3_summary)
        );
    }

    /**
     * @param mixed $summary
     * @return array{observation_present:bool,highest_severity:string|null,highest_confidence:string|null,categories:array<int,string>}|null
     * @throws \InvalidArgumentException On malformed summaries.
     */
    private static function validate_m6_summary($summary): ?array
    {
        if ($summary === null) {
            return null;
        }

        if (!is_array($summary)
            || !array_key_exists('observation_present', $summary)
            || !array_key_exists('highest_severity', $summary)
            || !array_key_exists('highest_confidence', $summary)
            || !array_key_exists('categories', $summary)) {
            throw new \InvalidArgumentException('Abuse observation M6 summary has an invalid shape.');
        }

        $categories_raw = $summary['categories'];

        if (!is_array($categories_raw) || count($categories_raw) > self::MAX_CATEGORIES) {
            throw new \InvalidArgumentException('Abuse observation M6 categories are out of range.');
        }

        $severities  = [self::SEVERITY_LOW, self::SEVERITY_MEDIUM, self::SEVERITY_HIGH];
        $confidences = [self::CONFIDENCE_LOW, self::CONFIDENCE_MEDIUM, self::CONFIDENCE_HIGH];

        $severity = null;

        if (!is_null($summary['highest_severity'])) {
            $candidate = $summary['highest_severity'];

            if (!is_string($candidate) || !in_array($candidate, $severities, true)) {
                throw new \InvalidArgumentException('Abuse observation M6 severity is not recognized.');
            }

            $severity = $candidate;
        }

        $confidence = null;

        if (!is_null($summary['highest_confidence'])) {
            $candidate = $summary['highest_confidence'];

            if (!is_string($candidate) || !in_array($candidate, $confidences, true)) {
                throw new \InvalidArgumentException('Abuse observation M6 confidence is not recognized.');
            }

            $confidence = $candidate;
        }

        $categories = [];

        foreach ($categories_raw as $category) {
            if (!is_string($category) || $category === '' || strlen($category) > 64
                || preg_match('/^[a-z][a-z0-9_]*$/', $category) !== 1) {
                throw new \InvalidArgumentException('Abuse observation M6 category is not recognized.');
            }

            if (!in_array($category, $categories, true)) {
                $categories[] = $category;
            }
        }

        return [
            'observation_present' => (bool) $summary['observation_present'],
            'highest_severity'    => $severity,
            'highest_confidence'  => $confidence,
            'categories'          => $categories,
        ];
    }

    /**
     * @param mixed $summary
     * @return array{auth_failure_observed:bool}|null
     * @throws \InvalidArgumentException On malformed summaries.
     */
    private static function validate_m3_summary($summary): ?array
    {
        if ($summary === null) {
            return null;
        }

        if (!is_array($summary) || !array_key_exists('auth_failure_observed', $summary)) {
            throw new \InvalidArgumentException('Abuse observation M3 summary has an invalid shape.');
        }

        return ['auth_failure_observed' => (bool) $summary['auth_failure_observed']];
    }

    public function actor_key(): ?ActorKey
    {
        return $this->actor_key;
    }

    public function timestamp(): int
    {
        return $this->timestamp;
    }

    public function route_family(): string
    {
        return $this->route_family;
    }

    public function method(): string
    {
        return $this->method;
    }

    public function is_authenticated(): bool
    {
        return $this->authenticated;
    }

    /**
     * Privileged context is informational only: representation
     * here grants no bypass authority anywhere.
     */
    public function is_privileged(): bool
    {
        return $this->privileged;
    }

    /**
     * @return array{observation_present:bool,highest_severity:string|null,highest_confidence:string|null,categories:array<int,string>}|null Defensive copy.
     */
    public function m6_summary(): ?array
    {
        if ($this->m6_summary === null) {
            return null;
        }

        $copy = $this->m6_summary;
        $copy['categories'] = [];

        foreach ($this->m6_summary['categories'] as $category) {
            $copy['categories'][] = $category;
        }

        return $copy;
    }

    /**
     * @return array{auth_failure_observed:bool}|null
     */
    public function m3_summary(): ?array
    {
        return $this->m3_summary === null ? null : ['auth_failure_observed' => $this->m3_summary['auth_failure_observed']];
    }

    /**
     * Bounded safe metadata: presence flags, closed tokens,
     * counts. No address, no payload, no identity material.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        $m6 = $this->m6_summary();

        return [
            'actor_key_present' => $this->actor_key !== null,
            'timestamp'         => $this->timestamp,
            'route_family'      => $this->route_family,
            'method'            => $this->method,
            'authenticated'     => $this->authenticated,
            'privileged'        => $this->privileged,
            'm6_present'        => $m6 !== null,
            'm6_categories'     => $m6 === null ? 0 : count($m6['categories']),
            'm3_present'        => $this->m3_summary !== null,
        ];
    }
}
