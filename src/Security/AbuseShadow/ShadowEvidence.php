<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseShadow;

use Kumaro\Shield\Security\Abuse\AutomationClassification;
use Kumaro\Shield\Security\Abuse\EvidenceFamily;
use Kumaro\Shield\Security\Abuse\ExpectedAutomation;
use Kumaro\Shield\Security\Abuse\FrequencyAssessment;
use Kumaro\Shield\Security\Abuse\ProbingAssessment;
use Kumaro\Shield\Security\Abuse\RiskModel;
use Kumaro\Shield\Security\Firewall\RouteClass;

/**
 * Bounded hypothetical-authorization input (M7.11).
 *
 * Everything a future authorizer may read, and nothing
 * else: closed assessment states (consumed, never
 * recomputed — there is deliberately no assessment input
 * to recompute from), closed context flags, and explicit
 * failure/health signals. Single representation per fact
 * (§28 by construction): there is no signal input (a
 * signal restates its assessment), no classification-history
 * input, and no payload input of any kind.
 *
 * Structurally incapable of carrying raw IP, actor key,
 * paths, URLs, query/POST/JSON/body values, cookies,
 * credentials, software strings, emails, usernames, or
 * user IDs: no such parameter exists. There is no UA
 * field — self-declared software strings have zero
 * authority here as everywhere in M7.
 *
 * All gating flags are required constructor inputs with no
 * permissive silent defaults: an authorizer must see each
 * signal explicitly, and malformed construction throws
 * (fail-closed at build time — unbuilt evidence authorizes
 * nothing).
 */
final class ShadowEvidence
{
    /**
     * @var array<int,string> Closed confidence tokens.
     */
    private const CONFIDENCES = ['low', 'medium', 'high'];

    /**
     * @var bool
     */
    private $actor_known;

    /**
     * @var bool
     */
    private $state_complete;

    /**
     * @var bool
     */
    private $state_degraded;

    /**
     * @var bool Saturation counts as degradation for
     *     authorization (inexact state never authorizes).
     */
    private $state_saturated;

    /**
     * @var bool
     */
    private $store_failed;

    /**
     * @var bool
     */
    private $telemetry_failed;

    /**
     * @var bool
     */
    private $circuit_healthy;

    /**
     * @var bool
     */
    private $global_enabled;

    /**
     * @var bool Future enforcement-only emergency disable state,
     *     modeled purely as input (no production constant added).
     */
    private $emergency_disable_active;

    /**
     * @var string Closed frequency band.
     */
    private $frequency_state;

    /**
     * @var string Closed probing band.
     */
    private $probing_state;

    /**
     * @var string Closed automation class.
     */
    private $classification;

    /**
     * @var string Closed risk band.
     */
    private $risk_band;

    /**
     * @var int 0..100.
     */
    private $risk_score;

    /**
     * @var array<int,string> Independent underlying families
     *     (sorted, deduped). The only multiplicity input.
     */
    private $families;

    /**
     * @var array<int,string> Nonzero risk families (sorted,
     *     deduped). Empty means no measured risk.
     */
    private $risk_families;

    /**
     * @var string Closed confidence token.
     */
    private $confidence;

    /**
     * @var string Closed route family.
     */
    private $route;

    /**
     * @var bool
     */
    private $authenticated;

    /**
     * @var bool
     */
    private $privileged;

    /**
     * @var string Closed trust kind.
     */
    private $trust_kind;

    /**
     * @var bool Strong anomaly under trust (observable, never
     *     self-asserted by the request).
     */
    private $strong_anomaly;

    /**
     * @var bool Network-aggregation ambiguity (anonymous with
     *     multiple contributing families).
     */
    private $nat_ambiguous;

    /**
     * @var array<string,int> Exact lineage map.
     */
    private $model_versions;

    /**
     * @var int Policy version the evidence was assessed under.
     */
    private $policy_version;

    /**
     * @param array<int,mixed> $families
     * @param array<int,mixed> $risk_families
     * @param array<string,int> $model_versions Exact lineage map.
     * @param int $policy_version
     * @param int $risk_score
     * @param string $frequency_state
     * @param string $probing_state
     * @param string $classification
     * @param string $risk_band
     * @param string $confidence
     * @param string $route
     * @param string $trust_kind
     */
    private function __construct(
        bool $actor_known,
        bool $state_complete,
        bool $state_degraded,
        bool $state_saturated,
        bool $store_failed,
        bool $telemetry_failed,
        bool $circuit_healthy,
        bool $global_enabled,
        bool $emergency_disable_active,
        string $frequency_state,
        string $probing_state,
        string $classification,
        string $risk_band,
        int $risk_score,
        array $families,
        array $risk_families,
        string $confidence,
        string $route,
        bool $authenticated,
        bool $privileged,
        string $trust_kind,
        bool $strong_anomaly,
        bool $nat_ambiguous,
        array $model_versions,
        int $policy_version
    ) {
        $this->actor_known              = $actor_known;
        $this->state_complete           = $state_complete;
        $this->state_degraded           = $state_degraded;
        $this->state_saturated          = $state_saturated;
        $this->store_failed             = $store_failed;
        $this->telemetry_failed         = $telemetry_failed;
        $this->circuit_healthy          = $circuit_healthy;
        $this->global_enabled           = $global_enabled;
        $this->emergency_disable_active = $emergency_disable_active;
        $this->frequency_state          = $frequency_state;
        $this->probing_state            = $probing_state;
        $this->classification           = $classification;
        $this->risk_band                = $risk_band;
        $this->risk_score               = $risk_score;
        $this->families                 = self::clean_families($families);
        $this->risk_families            = self::clean_families($risk_families);
        $this->confidence               = $confidence;
        $this->route                    = $route;
        $this->authenticated            = $authenticated;
        $this->privileged               = $privileged;
        $this->trust_kind               = $trust_kind;
        $this->strong_anomaly           = $strong_anomaly;
        $this->nat_ambiguous            = $nat_ambiguous;
        $this->model_versions           = $model_versions;
        $this->policy_version           = $policy_version;
    }

    /**
     * @param array<int,mixed> $families
     * @param array<int,mixed> $risk_families
     * @param mixed $model_versions
     * @param mixed $policy_version
     * @param mixed $risk_score
     * @param mixed $frequency_state
     * @param mixed $probing_state
     * @param mixed $classification
     * @param mixed $risk_band
     * @param mixed $confidence
     * @param mixed $route
     * @param mixed $trust_kind
     * @throws \InvalidArgumentException On any out-of-contract input.
     */
    public static function from_parts(
        bool $actor_known,
        bool $state_complete,
        bool $state_degraded,
        bool $state_saturated,
        bool $store_failed,
        bool $telemetry_failed,
        bool $circuit_healthy,
        bool $global_enabled,
        bool $emergency_disable_active,
        $frequency_state,
        $probing_state,
        $classification,
        $risk_band,
        $risk_score,
        $families,
        $risk_families,
        $confidence,
        $route,
        bool $authenticated,
        bool $privileged,
        $trust_kind,
        bool $strong_anomaly,
        bool $nat_ambiguous,
        $model_versions,
        $policy_version
    ): self {
        $frequency_states = [
            FrequencyAssessment::INSUFFICIENT_EVIDENCE,
            FrequencyAssessment::EXPECTED,
            FrequencyAssessment::ELEVATED,
            FrequencyAssessment::HIGH,
            FrequencyAssessment::EXTREME,
        ];

        $probing_states = [
            ProbingAssessment::INSUFFICIENT_EVIDENCE,
            ProbingAssessment::EXPECTED,
            ProbingAssessment::ELEVATED,
            ProbingAssessment::HIGH,
            ProbingAssessment::EXTREME,
        ];

        if (!is_string($frequency_state) || !in_array($frequency_state, $frequency_states, true)) {
            throw new \InvalidArgumentException('Shadow evidence frequency state is not recognized.');
        }

        if (!is_string($probing_state) || !in_array($probing_state, $probing_states, true)) {
            throw new \InvalidArgumentException('Shadow evidence probing state is not recognized.');
        }

        if (!is_string($classification)
            || !in_array($classification, AutomationClassification::all(), true)) {
            throw new \InvalidArgumentException('Shadow evidence classification is not recognized.');
        }

        if (!is_string($risk_band)
            || !in_array($risk_band, [
                RiskModel::BAND_NEUTRAL,
                RiskModel::BAND_WATCH,
                RiskModel::BAND_ELEVATED,
                RiskModel::BAND_HIGH,
            ], true)) {
            throw new \InvalidArgumentException('Shadow evidence risk band is not recognized.');
        }

        if (!is_int($risk_score) || $risk_score < 0 || $risk_score > RiskModel::MAX_SCORE) {
            throw new \InvalidArgumentException('Shadow evidence risk score is out of range.');
        }

        if (!is_string($confidence) || !in_array($confidence, self::CONFIDENCES, true)) {
            throw new \InvalidArgumentException('Shadow evidence confidence is not recognized.');
        }

        if (!is_string($route) || !RouteClass::is_valid($route)) {
            throw new \InvalidArgumentException('Shadow evidence route is not recognized.');
        }

        if (!is_string($trust_kind) || !in_array($trust_kind, ExpectedAutomation::all(), true)) {
            throw new \InvalidArgumentException('Shadow evidence trust kind is not recognized.');
        }

        if (!ShadowModelVersions::is_valid_map($model_versions)) {
            throw new \InvalidArgumentException('Shadow evidence model versions are malformed.');
        }

        if (!is_int($policy_version) || $policy_version < 1) {
            throw new \InvalidArgumentException('Shadow evidence policy version is out of range.');
        }

        /** @var array<string,int> $versions Exact lineage, key-validated above. */
        $versions = [];

        foreach (ShadowModelVersions::keys() as $key) {
            $versions[$key] = ShadowModelVersions::require_int($model_versions, $key);
        }

        return new self(
            $actor_known,
            $state_complete,
            $state_degraded,
            $state_saturated,
            $store_failed,
            $telemetry_failed,
            $circuit_healthy,
            $global_enabled,
            $emergency_disable_active,
            $frequency_state,
            $probing_state,
            $classification,
            $risk_band,
            $risk_score,
            $families,
            $risk_families,
            $confidence,
            $route,
            $authenticated,
            $privileged,
            $trust_kind,
            $strong_anomaly,
            $nat_ambiguous,
            $versions,
            $policy_version
        );
    }

    /**
     * @param mixed $families
     * @return array<int,string> Sorted deduped closed families.
     * @throws \InvalidArgumentException On unrecognized families.
     */
    private static function clean_families($families): array
    {
        if (!is_array($families)) {
            throw new \InvalidArgumentException('Shadow evidence families must be an array.');
        }

        $clean = [];

        foreach ($families as $family) {
            if (!is_string($family) || !EvidenceFamily::is_valid($family)) {
                throw new \InvalidArgumentException('Shadow evidence family is not recognized.');
            }

            if (!in_array($family, $clean, true)) {
                $clean[] = $family;
            }
        }

        sort($clean, SORT_STRING);

        return $clean;
    }

    public function is_actor_known(): bool
    {
        return $this->actor_known;
    }

    public function is_state_complete(): bool
    {
        return $this->state_complete;
    }

    public function is_state_degraded(): bool
    {
        return $this->state_degraded;
    }

    public function is_state_saturated(): bool
    {
        return $this->state_saturated;
    }

    public function has_store_failed(): bool
    {
        return $this->store_failed;
    }

    public function has_telemetry_failed(): bool
    {
        return $this->telemetry_failed;
    }

    public function is_circuit_healthy(): bool
    {
        return $this->circuit_healthy;
    }

    public function is_global_enabled(): bool
    {
        return $this->global_enabled;
    }

    public function is_emergency_disable_active(): bool
    {
        return $this->emergency_disable_active;
    }

    public function frequency_state(): string
    {
        return $this->frequency_state;
    }

    public function probing_state(): string
    {
        return $this->probing_state;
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

    /**
     * @return array<int,string>
     */
    public function families(): array
    {
        return $this->families;
    }

    /**
     * @return array<int,string>
     */
    public function risk_families(): array
    {
        return $this->risk_families;
    }

    public function confidence(): string
    {
        return $this->confidence;
    }

    public function route(): string
    {
        return $this->route;
    }

    public function is_authenticated(): bool
    {
        return $this->authenticated;
    }

    public function is_privileged(): bool
    {
        return $this->privileged;
    }

    public function trust_kind(): string
    {
        return $this->trust_kind;
    }

    public function is_trusted(): bool
    {
        return $this->trust_kind !== ExpectedAutomation::NONE;
    }

    public function has_strong_anomaly(): bool
    {
        return $this->strong_anomaly;
    }

    public function is_nat_ambiguous(): bool
    {
        return $this->nat_ambiguous;
    }

    /**
     * @return array<string,int>
     */
    public function model_versions(): array
    {
        return $this->model_versions;
    }

    public function policy_version(): int
    {
        return $this->policy_version;
    }

    /**
     * Bounded safe metadata: bands, flags, versions. No
     * identity or payload exists here to leak.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'actor_known'              => $this->actor_known,
            'state_complete'           => $this->state_complete,
            'state_degraded'           => $this->state_degraded,
            'state_saturated'          => $this->state_saturated,
            'store_failed'             => $this->store_failed,
            'telemetry_failed'         => $this->telemetry_failed,
            'circuit_healthy'          => $this->circuit_healthy,
            'global_enabled'           => $this->global_enabled,
            'emergency_disable_active' => $this->emergency_disable_active,
            'frequency_state'          => $this->frequency_state,
            'probing_state'            => $this->probing_state,
            'classification'           => $this->classification,
            'risk_band'                => $this->risk_band,
            'risk_score'               => $this->risk_score,
            'families'                 => $this->families,
            'risk_families'            => $this->risk_families,
            'confidence'               => $this->confidence,
            'route'                    => $this->route,
            'authenticated'            => $this->authenticated,
            'privileged'               => $this->privileged,
            'trust_kind'               => $this->trust_kind,
            'strong_anomaly'           => $this->strong_anomaly,
            'nat_ambiguous'            => $this->nat_ambiguous,
            'model_versions'           => $this->model_versions,
            'policy_version'           => $this->policy_version,
        ];
    }
}
