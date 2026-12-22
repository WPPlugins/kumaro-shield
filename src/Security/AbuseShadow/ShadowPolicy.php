<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseShadow;

use Kumaro\Shield\Security\Abuse\AutomationClassification;
use Kumaro\Shield\Security\Abuse\RiskModel;
use Kumaro\Shield\Security\Firewall\RouteClass;

/**
 * Immutable synthetic/internal shadow policy (M7.11).
 *
 * A candidate-specific hypothetical: what a future reviewed
 * candidate WOULD recommend for matching evidence, and under
 * which exact lineage it may be considered. There is no
 * production candidate (FIRST_M7_ENFORCEMENT_CANDIDATE =
 * NONE): every instance is synthetic/internal, built
 * explicitly in tests or future explicitly opted-in
 * harnesses. No registry, factory default, bootstrap path,
 * setting, or UI constructs one — explicit internal
 * construction is the only opt-in that exists.
 *
 * Pure: recommend() reads only the given evidence and this
 * policy's own closed fields. No WP globals, no DB, no
 * filesystem, no network, no event dispatch, no response
 * mutation, no clock. Malformed construction throws
 * (fail-closed at build time — unbuilt policies recommend
 * nothing); degenerate but well-formed input recommends
 * MONITOR rather than failing.
 */
final class ShadowPolicy
{
    /**
     * Maximum candidate/scope identifier length.
     */
    public const MAX_ID_LENGTH = 64;

    /**
     * @var string
     */
    private $candidate_id;

    /**
     * @var int Candidate revision (≥1; new revisions never
     *     inherit old authority).
     */
    private $candidate_revision;

    /**
     * @var int Policy version this candidate was reviewed under.
     */
    private $policy_version;

    /**
     * @var string Conceptual action (MONITOR or restrictive).
     */
    private $action;

    /**
     * @var string Applicability scope label (closed charset,
     *     never a URL or path match).
     */
    private $scope;

    /**
     * @var array<string,int> Exact supported lineage.
     */
    private $supported_model_versions;

    /**
     * @var array<int,string> Closed classes this candidate
     *     considers (empty = none).
     */
    private $allowed_classes;

    /**
     * @var array<int,string> Closed bands this candidate
     *     considers (empty = none).
     */
    private $allowed_risk_bands;

    /**
     * @var int Minimum independent families (≥1).
     */
    private $min_families;

    /**
     * @var array<int,string> Closed eligible routes (empty =
     *     none eligible).
     */
    private $eligible_routes;

    /**
     * @var bool Whether explicitly reviewed uncertain-NAT
     *     conditions are permitted (default false).
     */
    private $allow_uncertain_nat;

    /**
     * @var bool Whether explicitly reviewed trusted-anomaly
     *     conditions are permitted (default false).
     */
    private $allow_trusted_anomaly;

    /**
     * @var int Maximum hypothetical duration seconds
     *     (0 for MONITOR policies, ≥1 otherwise, always
     *     within the global cap).
     */
    private $max_duration_seconds;

    /**
     * @param array<int,mixed> $allowed_classes
     * @param array<int,mixed> $allowed_risk_bands
     * @param array<int,mixed> $eligible_routes
     * @param array<string,int> $model_versions Exact lineage map.
     * @param string $candidate_id
     * @param int $candidate_revision
     * @param int $policy_version
     * @param string $action
     * @param string $scope
     * @param int $min_families
     * @param int $max_duration_seconds
     */
    private function __construct(
        string $candidate_id,
        int $candidate_revision,
        int $policy_version,
        string $action,
        string $scope,
        array $model_versions,
        array $allowed_classes,
        array $allowed_risk_bands,
        int $min_families,
        array $eligible_routes,
        bool $allow_uncertain_nat,
        bool $allow_trusted_anomaly,
        int $max_duration_seconds
    ) {
        $this->candidate_id             = $candidate_id;
        $this->candidate_revision       = $candidate_revision;
        $this->policy_version           = $policy_version;
        $this->action                   = $action;
        $this->scope                    = $scope;
        $this->supported_model_versions = $model_versions;
        $this->allowed_classes          = self::clean_strings($allowed_classes);
        $this->allowed_risk_bands       = self::clean_strings($allowed_risk_bands);
        $this->min_families             = $min_families;
        $this->eligible_routes          = self::clean_strings($eligible_routes);
        $this->allow_uncertain_nat      = $allow_uncertain_nat;
        $this->allow_trusted_anomaly    = $allow_trusted_anomaly;
        $this->max_duration_seconds     = $max_duration_seconds;
    }

    /**
     * @param array<int,mixed> $allowed_classes
     * @param array<int,mixed> $allowed_risk_bands
     * @param array<int,mixed> $eligible_routes
     * @param mixed $model_versions
     * @param mixed $candidate_id
     * @param mixed $candidate_revision
     * @param mixed $policy_version
     * @param mixed $action
     * @param mixed $scope
     * @param mixed $min_families
     * @param mixed $max_duration_seconds
     * @throws \InvalidArgumentException On any out-of-contract input.
     */
    public static function create(
        $candidate_id,
        $candidate_revision,
        $policy_version,
        $action,
        $scope,
        $model_versions,
        $allowed_classes,
        $allowed_risk_bands,
        $min_families,
        $eligible_routes,
        bool $allow_uncertain_nat,
        bool $allow_trusted_anomaly,
        $max_duration_seconds
    ): self {
        if (!is_string($candidate_id) || !self::is_valid_id($candidate_id)) {
            throw new \InvalidArgumentException('Shadow policy candidate id is malformed.');
        }

        if (!is_int($candidate_revision) || $candidate_revision < 1) {
            throw new \InvalidArgumentException('Shadow policy candidate revision is out of range.');
        }

        if (!is_int($policy_version) || $policy_version < 1) {
            throw new \InvalidArgumentException('Shadow policy version is out of range.');
        }

        if (!is_string($action) || !ShadowAction::is_valid($action)) {
            throw new \InvalidArgumentException('Shadow policy action is not recognized.');
        }

        if (!is_string($scope) || !self::is_valid_id($scope)) {
            throw new \InvalidArgumentException('Shadow policy scope is malformed.');
        }

        if (!ShadowModelVersions::is_valid_map($model_versions)) {
            throw new \InvalidArgumentException('Shadow policy model versions are malformed.');
        }

        /** @var array<string,int> $lineage Exact lineage, key-validated above. */
        $lineage = [];

        foreach (ShadowModelVersions::keys() as $key) {
            $lineage[$key] = ShadowModelVersions::require_int($model_versions, $key);
        }

        $classes = self::clean_classes($allowed_classes);
        $bands   = self::clean_bands($allowed_risk_bands);
        $routes  = self::clean_routes($eligible_routes);

        if (!is_int($min_families) || $min_families < 1) {
            throw new \InvalidArgumentException('Shadow policy family minimum is out of range.');
        }

        if (!is_int($max_duration_seconds)
            || $max_duration_seconds < 0
            || $max_duration_seconds > ShadowDuration::GLOBAL_MAX_SECONDS) {
            throw new \InvalidArgumentException('Shadow policy duration is out of range.');
        }

        if ($action === ShadowAction::MONITOR && $max_duration_seconds !== 0) {
            throw new \InvalidArgumentException('Shadow monitor policy must carry zero duration.');
        }

        if ($action !== ShadowAction::MONITOR && $max_duration_seconds < 1) {
            throw new \InvalidArgumentException('Shadow restrictive policy requires a positive duration.');
        }

        return new self(
            $candidate_id,
            $candidate_revision,
            $policy_version,
            $action,
            $scope,
            $lineage,
            $classes,
            $bands,
            $min_families,
            $routes,
            $allow_uncertain_nat,
            $allow_trusted_anomaly,
            $max_duration_seconds
        );
    }

    /**
     * The production stance: a policy that always recommends
     * MONITOR with zero duration. This is the only policy
     * shape reachable without explicit synthetic
     * construction — current production behavior resolves
     * to MONITOR by construction, not by flag.
     *
     * @param mixed $model_versions Exact lineage map.
     * @param mixed $policy_version Policy version under review.
     * @throws \InvalidArgumentException On malformed lineage.
     */
    public static function monitor_only($model_versions, $policy_version): self
    {
        return self::create(
            'monitor-only',
            1,
            $policy_version,
            ShadowAction::MONITOR,
            'global',
            $model_versions,
            [],
            [],
            1,
            [],
            false,
            false,
            0
        );
    }

    /**
     * @param mixed $value
     */
    private static function is_valid_id($value): bool
    {
        return is_string($value)
            && $value !== ''
            && strlen($value) <= self::MAX_ID_LENGTH
            && preg_match('/^[A-Za-z0-9:_.-]+$/', $value) === 1;
    }

    /**
     * @param mixed $values
     * @return array<int,string>
     */
    private static function clean_strings($values): array
    {
        if (!is_array($values)) {
            return [];
        }

        $clean = [];

        foreach ($values as $value) {
            if (is_string($value) && !in_array($value, $clean, true)) {
                $clean[] = $value;
            }
        }

        sort($clean, SORT_STRING);

        return $clean;
    }

    /**
     * @param mixed $values
     * @return array<int,string>
     * @throws \InvalidArgumentException On unrecognized classes.
     */
    private static function clean_classes($values): array
    {
        $clean = self::clean_strings($values);

        foreach ($clean as $class) {
            if (!in_array($class, AutomationClassification::all(), true)) {
                throw new \InvalidArgumentException('Shadow policy class is not recognized.');
            }
        }

        return $clean;
    }

    /**
     * @param mixed $values
     * @return array<int,string>
     * @throws \InvalidArgumentException On unrecognized bands.
     */
    private static function clean_bands($values): array
    {
        $clean = self::clean_strings($values);
        $bands = [
            RiskModel::BAND_NEUTRAL,
            RiskModel::BAND_WATCH,
            RiskModel::BAND_ELEVATED,
            RiskModel::BAND_HIGH,
        ];

        foreach ($clean as $band) {
            if (!in_array($band, $bands, true)) {
                throw new \InvalidArgumentException('Shadow policy risk band is not recognized.');
            }
        }

        return $clean;
    }

    /**
     * @param mixed $values
     * @return array<int,string>
     * @throws \InvalidArgumentException On unrecognized routes.
     */
    private static function clean_routes($values): array
    {
        $clean = self::clean_strings($values);

        foreach ($clean as $route) {
            if (!RouteClass::is_valid($route)) {
                throw new \InvalidArgumentException('Shadow policy route is not recognized.');
            }
        }

        return $clean;
    }

    /**
     * Recommend the hypothetical action for bounded evidence.
     * Pure: reads only this policy and the given evidence.
     * MONITOR policies always recommend MONITOR; candidacy
     * requires class, band, family count, and route to match
     * simultaneously (necessary conditions only —
     * authorization still decides hypothetical authority).
     */
    public function recommend(ShadowEvidence $evidence): ShadowPolicyDecision
    {
        if ($this->action === ShadowAction::MONITOR) {
            return ShadowPolicyDecision::create(
                ShadowAction::MONITOR,
                [ShadowReason::POLICY_MONITOR_ONLY],
                $this->policy_version,
                0,
                $evidence->confidence()
            );
        }

        $reasons = [];
        $matched = true;

        if (!in_array($evidence->classification(), $this->allowed_classes, true)) {
            $matched   = false;
            $reasons[] = ShadowReason::CLASS_NOT_CANDIDATE;
        } else {
            $reasons[] = ShadowReason::CANDIDATE_CLASS;
        }

        if (!in_array($evidence->risk_band(), $this->allowed_risk_bands, true)) {
            $matched   = false;
            $reasons[] = ShadowReason::BAND_NOT_CANDIDATE;
        } else {
            $reasons[] = ShadowReason::CANDIDATE_BAND;
        }

        if (count($evidence->families()) < $this->min_families) {
            $matched   = false;
            $reasons[] = ShadowReason::INSUFFICIENT_FAMILIES;
        } elseif (count($evidence->families()) >= 2) {
            $reasons[] = ShadowReason::MULTI_FAMILY;
        }

        if (!in_array($evidence->route(), $this->eligible_routes, true)) {
            $matched   = false;
            $reasons[] = ShadowReason::ROUTE_INELIGIBLE;
        }

        if ($evidence->is_trusted() && $evidence->has_strong_anomaly()) {
            $reasons[] = ShadowReason::TRUSTED_ANOMALY;
        }

        if (!$matched) {
            return ShadowPolicyDecision::create(
                ShadowAction::MONITOR,
                $reasons,
                $this->policy_version,
                0,
                $evidence->confidence()
            );
        }

        return ShadowPolicyDecision::create(
            $this->action,
            $reasons,
            $this->policy_version,
            $this->max_duration_seconds,
            $evidence->confidence()
        );
    }

    public function candidate_id(): string
    {
        return $this->candidate_id;
    }

    public function candidate_revision(): int
    {
        return $this->candidate_revision;
    }

    public function policy_version(): int
    {
        return $this->policy_version;
    }

    public function action(): string
    {
        return $this->action;
    }

    public function scope(): string
    {
        return $this->scope;
    }

    /**
     * @return array<string,int>
     */
    public function supported_model_versions(): array
    {
        return $this->supported_model_versions;
    }

    /**
     * @return array<int,string>
     */
    public function allowed_classes(): array
    {
        return $this->allowed_classes;
    }

    /**
     * @return array<int,string>
     */
    public function allowed_risk_bands(): array
    {
        return $this->allowed_risk_bands;
    }

    public function min_families(): int
    {
        return $this->min_families;
    }

    /**
     * @return array<int,string>
     */
    public function eligible_routes(): array
    {
        return $this->eligible_routes;
    }

    public function allows_uncertain_nat(): bool
    {
        return $this->allow_uncertain_nat;
    }

    public function allows_trusted_anomaly(): bool
    {
        return $this->allow_trusted_anomaly;
    }

    public function max_duration_seconds(): int
    {
        return $this->max_duration_seconds;
    }

    /**
     * @return array<string,mixed> Bounded safe metadata.
     */
    public function describe(): array
    {
        return [
            'candidate_id'             => $this->candidate_id,
            'candidate_revision'       => $this->candidate_revision,
            'policy_version'           => $this->policy_version,
            'action'                   => $this->action,
            'scope'                    => $this->scope,
            'supported_model_versions' => $this->supported_model_versions,
            'allowed_classes'          => $this->allowed_classes,
            'allowed_risk_bands'       => $this->allowed_risk_bands,
            'min_families'             => $this->min_families,
            'eligible_routes'          => $this->eligible_routes,
            'allow_uncertain_nat'      => $this->allow_uncertain_nat,
            'allow_trusted_anomaly'    => $this->allow_trusted_anomaly,
            'max_duration_seconds'     => $this->max_duration_seconds,
        ];
    }
}
