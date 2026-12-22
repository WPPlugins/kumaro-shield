<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Immutable enforcement authorization package (M6.10).
 *
 * The exact tuple that alone can make a future denial
 * eligible: rule, revision, source, representations,
 * evidence code, minimum confidence, category, and an
 * explicit authorization version. Authority flows from
 * this package — never from rule capability (production
 * rules stay monitor-only), never from severity,
 * confidence, age, or match frequency.
 *
 * There is deliberately no enabled flag and no global
 * switch on this type: presence of a package in an
 * explicitly controlled composition IS the enablement,
 * and production composition holds no package at all.
 * Malformed stored input yields no package (null), never
 * a permissive one.
 */
final class WafEnforcementAuthorization
{
    /**
     * Explicit authorization version. A material change to
     * what this package authorizes ships a new version;
     * unknown versions never authorize.
     */
    public const AUTHORIZATION_VERSION = 1;

    /**
     * @var string
     */
    private $rule_id;

    /**
     * @var int
     */
    private $revision;

    /**
     * @var string
     */
    private $source;

    /**
     * @var array<int,string> Approved representations.
     */
    private $representations;

    /**
     * @var string
     */
    private $evidence_code;

    /**
     * @var string
     */
    private $minimum_confidence;

    /**
     * @var string
     */
    private $category;

    /**
     * @var int
     */
    private $authorization_version;

    /**
     * @param array<int,string> $representations
     */
    private function __construct(
        string $rule_id,
        int $revision,
        string $source,
        array $representations,
        string $evidence_code,
        string $minimum_confidence,
        string $category,
        int $authorization_version
    ) {
        $this->rule_id              = $rule_id;
        $this->revision             = $revision;
        $this->source               = $source;
        $this->representations      = $representations;
        $this->evidence_code        = $evidence_code;
        $this->minimum_confidence   = $minimum_confidence;
        $this->category             = $category;
        $this->authorization_version = $authorization_version;
    }

    /**
     * The single M6.9B-validated candidate package: traversal
     * rule at revision 2, PATH raw/normalized views, the
     * enforcement-grade evidence code, HIGH minimum
     * confidence, version 1. The only authorization any
     * M6.10 composition may hold.
     */
    public static function for_candidate(): self
    {
        return new self(
            'waf.path_traversal.dot_segment_sequence',
            2,
            RequestSource::PATH,
            [RequestRepresentation::RAW, RequestRepresentation::NORMALIZED],
            'sensitive_target_traversal',
            WafRule::CONFIDENCE_HIGH,
            WafCategory::PATH_TRAVERSAL,
            self::AUTHORIZATION_VERSION
        );
    }

    /**
     * @param array<array-key,mixed> $representations Approved views (validated here).
     *
     * @throws \InvalidArgumentException On malformed packages.
     */
    public static function create(
        string $rule_id,
        int $revision,
        string $source,
        array $representations,
        string $evidence_code,
        string $minimum_confidence,
        string $category,
        int $authorization_version
    ): self {
        if ($rule_id === '' || strlen($rule_id) > FirewallBounds::MAX_RULE_ID_LENGTH) {
            throw new \InvalidArgumentException('Authorization rule ID is invalid.');
        }

        if ($revision < 1) {
            throw new \InvalidArgumentException('Authorization revision must be positive.');
        }

        if (!RequestSource::is_valid($source)) {
            throw new \InvalidArgumentException('Authorization source is invalid.');
        }

        $clean_representations = [];

        foreach (array_values($representations) as $representation) {
            if (!is_string($representation) || !RequestRepresentation::is_valid($representation)) {
                throw new \InvalidArgumentException('Authorization representations must be known.');
            }

            if (!in_array($representation, $clean_representations, true)) {
                $clean_representations[] = $representation;
            }
        }

        if ($clean_representations === []) {
            throw new \InvalidArgumentException('Authorization must approve at least one representation.');
        }

        if ($evidence_code === '' || strlen($evidence_code) > FirewallBounds::MAX_EVIDENCE_CODE_LENGTH) {
            throw new \InvalidArgumentException('Authorization evidence code is invalid.');
        }

        if ($minimum_confidence !== WafRule::CONFIDENCE_HIGH
            && $minimum_confidence !== WafRule::CONFIDENCE_MEDIUM
            && $minimum_confidence !== WafRule::CONFIDENCE_LOW) {
            throw new \InvalidArgumentException('Authorization minimum confidence is invalid.');
        }

        WafCategory::assert_valid($category);

        if ($authorization_version < 1) {
            throw new \InvalidArgumentException('Authorization version must be positive.');
        }

        return new self(
            $rule_id,
            $revision,
            $source,
            $clean_representations,
            $evidence_code,
            $minimum_confidence,
            $category,
            $authorization_version
        );
    }

    /**
     * Tolerant construction from untrusted input. ANY malformed
     * field yields no package (null): malformed configuration
     * authorizes nothing, and fails toward monitor, never
     * toward denial.
     *
     * @param mixed $config Untrusted authorization-shaped input.
     */
    public static function from_untrusted($config): ?self
    {
        if (!is_array($config)) {
            return null;
        }

        $rule_id = isset($config['rule_id']) ? $config['rule_id'] : null;
        $revision = isset($config['revision']) ? $config['revision'] : null;
        $source = isset($config['source']) ? $config['source'] : null;
        $representations = isset($config['representations']) ? $config['representations'] : null;
        $evidence = isset($config['evidence_code']) ? $config['evidence_code'] : null;
        $minimum = isset($config['minimum_confidence']) ? $config['minimum_confidence'] : null;
        $category = isset($config['category']) ? $config['category'] : null;
        $version = isset($config['authorization_version']) ? $config['authorization_version'] : null;

        if (!is_string($rule_id) || $rule_id === '' || strlen($rule_id) > FirewallBounds::MAX_RULE_ID_LENGTH) {
            return null;
        }

        if (!is_int($revision) || $revision < 1) {
            return null;
        }

        if (!is_string($source) || !RequestSource::is_valid($source)) {
            return null;
        }

        if (!is_array($representations) || $representations === []) {
            return null;
        }

        foreach (array_values($representations) as $representation) {
            if (!is_string($representation) || !RequestRepresentation::is_valid($representation)) {
                return null;
            }
        }

        if (!is_string($evidence) || $evidence === '' || strlen($evidence) > FirewallBounds::MAX_EVIDENCE_CODE_LENGTH) {
            return null;
        }

        if ($minimum !== WafRule::CONFIDENCE_HIGH
            && $minimum !== WafRule::CONFIDENCE_MEDIUM
            && $minimum !== WafRule::CONFIDENCE_LOW) {
            return null;
        }

        if (!is_string($category)) {
            return null;
        }

        try {
            WafCategory::assert_valid($category);
        } catch (\InvalidArgumentException $failure) {
            unset($failure);

            return null;
        }

        if (!is_int($version) || $version < 1) {
            return null;
        }

        return self::create(
            $rule_id,
            $revision,
            $source,
            array_values($representations),
            $evidence,
            $minimum,
            $category,
            $version
        );
    }

    public function rule_id(): string
    {
        return $this->rule_id;
    }

    public function revision(): int
    {
        return $this->revision;
    }

    public function source(): string
    {
        return $this->source;
    }

    /**
     * @return array<int,string>
     */
    public function representations(): array
    {
        return $this->representations;
    }

    public function evidence_code(): string
    {
        return $this->evidence_code;
    }

    public function minimum_confidence(): string
    {
        return $this->minimum_confidence;
    }

    public function category(): string
    {
        return $this->category;
    }

    public function authorization_version(): int
    {
        return $this->authorization_version;
    }

    /**
     * Authority identity: entries sharing rule ID and
     * revision speak with one voice, so any second entry
     * for the pair is a conflict, never a complement.
     */
    public function authority_key(): string
    {
        return $this->rule_id . '@' . $this->revision;
    }

    /**
     * Secret-free serialization: identifiers, vocabulary,
     * versions. No payload, no evidence values.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'rule_id'              => $this->rule_id,
            'revision'             => $this->revision,
            'source'               => $this->source,
            'representations'      => $this->representations,
            'evidence_code'        => $this->evidence_code,
            'minimum_confidence'   => $this->minimum_confidence,
            'category'             => $this->category,
            'authorization_version' => $this->authorization_version,
        ];
    }
}
