<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Immutable shadow-only simulation contract (M6.8).
 *
 * Describes which future enforcement semantics the shadow
 * evaluator models — it never authorizes anything. The
 * modeled semantics are frozen and conservative: HIGH
 * minimum confidence, LOW false-positive-risk ceiling,
 * incomplete/truncated/failed evaluations never eligible,
 * context adjustments always applied. There are no knobs
 * for thresholds because shadow telemetry must approximate
 * one plausibly deployable policy, not an arbitrary sweep.
 *
 * This type is unusable by any response path: it carries no
 * enforcement flag, only a simulation mode that defaults to
 * OFF. Malformed stored input collapses to disabled, never
 * to an enabled simulation.
 */
final class ShadowPolicy
{
    /**
     * Explicit shadow-policy version. A material change to the
     * modeled semantics ships a new version; unknown versions
     * fail safe to disabled.
     */
    public const SHADOW_POLICY_VERSION = 1;

    /**
     * @var ShadowMode
     */
    private $mode;

    /**
     * @var int
     */
    private $policy_version;

    /**
     * @var array<int,string> Categories eligible for would-block,
     *     listed explicitly (omitting the argument means all).
     *     Observations in other categories still monitor.
     */
    private $enabled_categories;

    /**
     * @var array<int,string> Evidence codes eligible for
     *     would-block. Empty means all evidence the other gates
     *     admit. Candidate analysis pins an explicit list so
     *     sibling evidence from the same rule stays monitor-only.
     */
    private $eligible_evidence_codes;

    /**
     * @param array<int,string> $enabled_categories
     * @param array<int,string> $eligible_evidence_codes
     */
    private function __construct(
        ShadowMode $mode,
        int $policy_version,
        array $enabled_categories,
        array $eligible_evidence_codes
    ) {
        $this->mode                    = $mode;
        $this->policy_version          = $policy_version;
        $this->enabled_categories      = $enabled_categories;
        $this->eligible_evidence_codes = $eligible_evidence_codes;
    }

    /**
     * Default: shadow simulation off. No telemetry beyond the
     * normal monitor path.
     */
    public static function disabled(): self
    {
        return new self(ShadowMode::off(), self::SHADOW_POLICY_VERSION, self::all_categories(), []);
    }

    /**
     * Explicit opt-in for simulation (test/local configuration
     * only — no administrator setting exists in M6.8).
     *
     * @param array<array-key,mixed> $enabled_categories Empty means all.
     * @param array<array-key,mixed> $eligible_evidence_codes Empty means all admitted evidence.
     *
     * @throws \InvalidArgumentException On unknown categories or malformed codes.
     */
    public static function enabled(array $enabled_categories = [], array $eligible_evidence_codes = []): self
    {
        return new self(
            ShadowMode::shadow(),
            self::SHADOW_POLICY_VERSION,
            self::clean_categories($enabled_categories),
            self::clean_evidence_codes($eligible_evidence_codes)
        );
    }

    /**
     * Tolerant construction from untrusted input. ANY malformed
     * field collapses the whole contract to disabled: malformed
     * configuration must never fail toward simulation, let
     * alone toward enforcement.
     *
     * @param mixed $config Untrusted shadow-policy-shaped input.
     */
    public static function from_untrusted($config): self
    {
        if (!is_array($config)) {
            return self::disabled();
        }

        $mode = isset($config['mode']) ? $config['mode'] : null;

        if (!ShadowMode::is_valid($mode)) {
            return self::disabled();
        }

        $version = isset($config['policy_version']) ? $config['policy_version'] : null;

        if ($version !== self::SHADOW_POLICY_VERSION) {
            return self::disabled();
        }

        $categories = isset($config['enabled_categories']) ? $config['enabled_categories'] : [];

        if (!is_array($categories)) {
            return self::disabled();
        }

        foreach (array_values($categories) as $category) {
            if (!is_string($category)) {
                return self::disabled();
            }

            try {
                WafCategory::assert_valid($category);
            } catch (\InvalidArgumentException $failure) {
                unset($failure);

                return self::disabled();
            }
        }

        $codes = isset($config['eligible_evidence_codes']) ? $config['eligible_evidence_codes'] : [];

        if (!is_array($codes)) {
            return self::disabled();
        }

        foreach (array_values($codes) as $code) {
            if (!is_string($code) || $code === '' || strlen($code) > FirewallBounds::MAX_EVIDENCE_CODE_LENGTH) {
                return self::disabled();
            }
        }

        if ($mode === ShadowMode::SHADOW) {
            return self::enabled(array_values($categories), array_values($codes));
        }

        return self::disabled();
    }

    /**
     * @return array<int,string>
     */
    private static function all_categories(): array
    {
        return [
            WafCategory::SQL_INJECTION,
            WafCategory::XSS,
            WafCategory::PATH_TRAVERSAL,
            WafCategory::FILE_INCLUSION,
            WafCategory::COMMAND_INJECTION,
            WafCategory::PHP_INJECTION,
            WafCategory::REQUEST_ANOMALY,
            WafCategory::PROTOCOL_ANOMALY,
            WafCategory::UPLOAD_ANOMALY,
        ];
    }

    /**
     * @param array<array-key,mixed> $categories
     * @return array<int,string>
     *
     * @throws \InvalidArgumentException On unknown categories.
     */
    private static function clean_categories(array $categories): array
    {
        $clean = [];

        foreach (array_values($categories) as $category) {
            if (!is_string($category)) {
                throw new \InvalidArgumentException('Shadow enabled categories must be strings.');
            }

            WafCategory::assert_valid($category);

            if (!in_array($category, $clean, true)) {
                $clean[] = $category;
            }
        }

        return $clean;
    }

    /**
     * @param array<array-key,mixed> $codes
     * @return array<int,string>
     *
     * @throws \InvalidArgumentException On malformed evidence codes.
     */
    private static function clean_evidence_codes(array $codes): array
    {
        $clean = [];

        foreach (array_values($codes) as $code) {
            if (!is_string($code) || $code === '' || strlen($code) > FirewallBounds::MAX_EVIDENCE_CODE_LENGTH) {
                throw new \InvalidArgumentException('Shadow evidence codes must be bounded strings.');
            }

            if (!in_array($code, $clean, true)) {
                $clean[] = $code;
            }
        }

        return $clean;
    }

    public function mode(): ShadowMode
    {
        return $this->mode;
    }

    public function is_enabled(): bool
    {
        return $this->mode->is_shadow();
    }

    public function policy_version(): int
    {
        return $this->policy_version;
    }

    /**
     * @return array<int,string> Explicit eligible categories.
     */
    public function enabled_categories(): array
    {
        return $this->enabled_categories;
    }

    /**
     * @return array<int,string> Explicit eligible evidence codes; empty means all admitted.
     */
    public function eligible_evidence_codes(): array
    {
        return $this->eligible_evidence_codes;
    }

    /**
     * Secret-free serialization: mode, version, vocabulary.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'mode'                    => $this->mode->value(),
            'policy_version'          => $this->policy_version,
            'enabled_categories'      => $this->enabled_categories,
            'eligible_evidence_codes' => $this->eligible_evidence_codes,
        ];
    }
}
