<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Immutable WAF policy (M6.4 foundation).
 *
 * What action the evidence *may* recommend — never an order to
 * enforce. Small on purpose: mode, explicit version,
 * block-eligible categories, minimum block confidence, and two
 * conservative flags. No scripting language, no remote/fleet/
 * cloud/AI sources: M6.4 policy is local builtin/config-domain
 * only, and nothing here is persisted (DB writes = 0).
 *
 * Production default is MONITOR_ONLY, under which no decision
 * can recommend BLOCK regardless of observations. The two
 * block-capable modes share every safety gate and differ in
 * exactly one documented way: BLOCK_HIGH_CONFIDENCE admits
 * only LOW false-positive-risk evidence, while STRICT — an
 * explicit, auditable opt-in — additionally admits MEDIUM
 * risk. Both keep HIGH confidence, full evaluation integrity,
 * enabled categories, and context adjustments mandatory.
 */
final class WafPolicy
{
    /**
     * Explicit policy version. Semantics must never change
     * silently: a future change ships a new version, and
     * unknown versions fail safe to monitor-only.
     */
    public const POLICY_VERSION = 1;

    /**
     * @var string
     */
    private $mode;

    /**
     * @var int
     */
    private $policy_version;

    /**
     * @var array<int,string> Categories eligible for BLOCK.
     *     Empty means all. Observations in other categories
     *     remain and still monitor — never erased.
     */
    private $enabled_categories;

    /**
     * @var string Minimum observation confidence for BLOCK.
     */
    private $minimum_block_confidence;

    /**
     * @var bool Reserved leniency switch, default false. Even
     *     when true, truncated/failed evaluations still refuse
     *     BLOCK in v1; the flag is versioned now so a future
     *     gate can define its semantics explicitly.
     */
    private $allow_incomplete_block;

    /**
     * @var bool Whether editor-context downgrades apply.
     *     Disabling only removes a leniency, never adds one.
     */
    private $context_adjustments;

    /**
     * @var bool Emergency-disable flag. A disabled policy
     *     recommends ALLOW for everything; evidence already
     *     evaluated is preserved, never rewritten.
     */
    private $disabled;

    /**
     * @param array<int,string> $enabled_categories
     */
    private function __construct(
        string $mode,
        int $policy_version,
        array $enabled_categories,
        string $minimum_block_confidence,
        bool $allow_incomplete_block,
        bool $context_adjustments,
        bool $disabled
    ) {
        $this->mode                     = $mode;
        $this->policy_version           = $policy_version;
        $this->enabled_categories       = $enabled_categories;
        $this->minimum_block_confidence = $minimum_block_confidence;
        $this->allow_incomplete_block   = $allow_incomplete_block;
        $this->context_adjustments      = $context_adjustments;
        $this->disabled                 = $disabled;
    }

    /**
     * @param array<array-key,mixed> $enabled_categories
     *
     * @throws \InvalidArgumentException On malformed policy.
     */
    public static function create(
        string $mode,
        int $policy_version,
        array $enabled_categories,
        string $minimum_block_confidence,
        bool $allow_incomplete_block,
        bool $context_adjustments,
        bool $disabled
    ): self {
        if (!WafPolicyMode::is_valid($mode)) {
            throw new \InvalidArgumentException('Invalid WAF policy mode.');
        }

        if ($policy_version !== self::POLICY_VERSION) {
            throw new \InvalidArgumentException('Unknown WAF policy version.');
        }

        $clean_categories = [];

        foreach (array_values($enabled_categories) as $category) {
            if (!is_string($category)) {
                throw new \InvalidArgumentException('Enabled categories must be strings.');
            }

            WafCategory::assert_valid($category);

            if (!in_array($category, $clean_categories, true)) {
                $clean_categories[] = $category;
            }
        }

        if ($minimum_block_confidence !== WafRule::CONFIDENCE_HIGH
            && $minimum_block_confidence !== WafRule::CONFIDENCE_MEDIUM
            && $minimum_block_confidence !== WafRule::CONFIDENCE_LOW) {
            throw new \InvalidArgumentException('Invalid minimum block confidence.');
        }

        return new self(
            $mode,
            $policy_version,
            $clean_categories,
            $minimum_block_confidence,
            $allow_incomplete_block,
            $context_adjustments,
            $disabled
        );
    }

    /**
     * Tolerant construction from untrusted stored input. ANY
     * malformed field — wrong shape, unknown mode or version,
     * invalid category or confidence — collapses the whole
     * policy to monitor-only: malformed configuration must
     * never fail toward aggression.
     *
     * @param mixed $config Untrusted policy-shaped input.
     */
    public static function from_untrusted($config): self
    {
        if (!is_array($config)) {
            return self::monitor_only();
        }

        $mode = isset($config['mode']) ? $config['mode'] : null;

        if (!is_string($mode) || !WafPolicyMode::is_valid($mode)) {
            return self::monitor_only();
        }

        $version = isset($config['policy_version']) ? $config['policy_version'] : null;

        if ($version !== self::POLICY_VERSION) {
            return self::monitor_only();
        }

        $categories = isset($config['enabled_categories']) ? $config['enabled_categories'] : [];

        if (!is_array($categories)) {
            return self::monitor_only();
        }

        foreach (array_values($categories) as $category) {
            if (!is_string($category)) {
                return self::monitor_only();
            }

            try {
                WafCategory::assert_valid($category);
            } catch (\InvalidArgumentException $failure) {
                unset($failure);

                return self::monitor_only();
            }
        }

        $minimum = isset($config['minimum_block_confidence']) ? $config['minimum_block_confidence'] : null;

        if ($minimum !== WafRule::CONFIDENCE_HIGH
            && $minimum !== WafRule::CONFIDENCE_MEDIUM
            && $minimum !== WafRule::CONFIDENCE_LOW) {
            return self::monitor_only();
        }

        foreach (['allow_incomplete_block', 'context_adjustments', 'disabled'] as $flag) {
            if (isset($config[$flag]) && !is_bool($config[$flag])) {
                return self::monitor_only();
            }
        }

        return self::create(
            $mode,
            self::POLICY_VERSION,
            array_values($categories),
            $minimum,
            isset($config['allow_incomplete_block']) && $config['allow_incomplete_block'] === true,
            !isset($config['context_adjustments']) || $config['context_adjustments'] === true,
            isset($config['disabled']) && $config['disabled'] === true
        );
    }

    /**
     * Production default: observe, never recommend blocking.
     */
    public static function monitor_only(): self
    {
        return new self(
            WafPolicyMode::MONITOR_ONLY,
            self::POLICY_VERSION,
            self::all_categories(),
            WafRule::CONFIDENCE_HIGH,
            false,
            true,
            false
        );
    }

    /**
     * Architectural block mode: HIGH-confidence, block-capable,
     * LOW-risk evidence in enabled categories — everything else
     * monitors. Not production-active.
     */
    public static function block_high_confidence(): self
    {
        return new self(
            WafPolicyMode::BLOCK_HIGH_CONFIDENCE,
            self::POLICY_VERSION,
            self::all_categories(),
            WafRule::CONFIDENCE_HIGH,
            false,
            true,
            false
        );
    }

    /**
     * Explicit opt-in: identical safety gates to
     * block_high_confidence, except MEDIUM false-positive-risk
     * evidence is additionally eligible. HIGH risk still
     * monitors; MEDIUM confidence still monitors. Not
     * production-active.
     */
    public static function strict(): self
    {
        return new self(
            WafPolicyMode::STRICT,
            self::POLICY_VERSION,
            self::all_categories(),
            WafRule::CONFIDENCE_HIGH,
            false,
            true,
            false
        );
    }

    /**
     * Emergency-disable semantics: recommend ALLOW for
     * everything while preserving already-evaluated evidence.
     * No runtime wiring in M6.4.
     */
    public static function disabled(): self
    {
        return new self(
            WafPolicyMode::MONITOR_ONLY,
            self::POLICY_VERSION,
            self::all_categories(),
            WafRule::CONFIDENCE_HIGH,
            false,
            true,
            true
        );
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

    public function mode(): string
    {
        return $this->mode;
    }

    public function policy_version(): int
    {
        return $this->policy_version;
    }

    /**
     * @return array<int,string> Empty means all categories eligible.
     */
    public function enabled_categories(): array
    {
        return $this->enabled_categories;
    }

    public function minimum_block_confidence(): string
    {
        return $this->minimum_block_confidence;
    }

    public function allow_incomplete_block(): bool
    {
        return $this->allow_incomplete_block;
    }

    public function context_adjustments(): bool
    {
        return $this->context_adjustments;
    }

    public function is_disabled(): bool
    {
        return $this->disabled;
    }

    /**
     * Secret-free serialization: vocabulary, version, flags.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'mode'                     => $this->mode,
            'policy_version'           => $this->policy_version,
            'enabled_categories'       => $this->enabled_categories,
            'minimum_block_confidence' => $this->minimum_block_confidence,
            'allow_incomplete_block'   => $this->allow_incomplete_block,
            'context_adjustments'      => $this->context_adjustments,
            'disabled'                 => $this->disabled,
        ];
    }
}
