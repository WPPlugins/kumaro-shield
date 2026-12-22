<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Immutable WAF observation (M6.3 foundation).
 *
 * One classified evidence item: which rule fired, at which
 * revision, with what impact/strength, on which declared
 * target, under which structural evidence code, for which
 * request — plus bounded metadata made of counts, flags, and
 * fixed-vocabulary labels only. OBSERVATION != FINAL_VERDICT:
 * there is no verdict field because this type cannot render
 * one. No raw matched text, no payload snippets, no secret
 * values: metadata values are bounded scalars, and matchers
 * are built to pass shape facts, never excerpts.
 */
final class WafObservation
{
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
    private $category;

    /**
     * @var string
     */
    private $severity;

    /**
     * @var string
     */
    private $confidence;

    /**
     * @var string
     */
    private $target_source;

    /**
     * @var string
     */
    private $target_representation;

    /**
     * @var string
     */
    private $evidence_code;

    /**
     * @var string
     */
    private $request_id;

    /**
     * @var array<string,bool|int|string|null>
     */
    private $metadata;

    /**
     * @param array<string,bool|int|string|null> $metadata
     */
    private function __construct(
        string $rule_id,
        int $revision,
        string $category,
        string $severity,
        string $confidence,
        string $target_source,
        string $target_representation,
        string $evidence_code,
        string $request_id,
        array $metadata
    ) {
        $this->rule_id               = $rule_id;
        $this->revision              = $revision;
        $this->category              = $category;
        $this->severity              = $severity;
        $this->confidence            = $confidence;
        $this->target_source         = $target_source;
        $this->target_representation = $target_representation;
        $this->evidence_code         = $evidence_code;
        $this->request_id            = $request_id;
        $this->metadata              = $metadata;
    }

    /**
     * @param array<array-key,mixed> $metadata Shape facts only
     *     (counts, flags, fixed labels) — validated here.
     *
     * @throws \InvalidArgumentException On malformed observations.
     */
    public static function create(
        string $rule_id,
        int $revision,
        string $category,
        string $severity,
        string $confidence,
        string $target_source,
        string $target_representation,
        string $evidence_code,
        string $request_id,
        array $metadata
    ): self {
        if ($rule_id === '' || strlen($rule_id) > FirewallBounds::MAX_RULE_ID_LENGTH) {
            throw new \InvalidArgumentException('Observation rule ID is invalid.');
        }

        if ($revision < 1) {
            throw new \InvalidArgumentException('Observation revision must be positive.');
        }

        WafCategory::assert_valid($category);

        if ($severity !== WafRule::SEVERITY_HIGH
            && $severity !== WafRule::SEVERITY_MEDIUM
            && $severity !== WafRule::SEVERITY_LOW) {
            throw new \InvalidArgumentException('Invalid observation severity.');
        }

        if ($confidence !== WafRule::CONFIDENCE_HIGH
            && $confidence !== WafRule::CONFIDENCE_MEDIUM
            && $confidence !== WafRule::CONFIDENCE_LOW) {
            throw new \InvalidArgumentException('Invalid observation confidence.');
        }

        if (!RequestSource::is_valid($target_source)
            || !RequestRepresentation::is_valid($target_representation)) {
            throw new \InvalidArgumentException('Observation target is invalid.');
        }

        if (!self::is_snake_code($evidence_code)) {
            throw new \InvalidArgumentException('Evidence code must be a bounded snake_case identifier.');
        }

        if ($request_id === '' || strlen($request_id) > FirewallBounds::MAX_REQUEST_ID_LENGTH) {
            throw new \InvalidArgumentException('Observation request ID is invalid.');
        }

        $clean = [];

        foreach ($metadata as $key => $value) {
            if (!is_string($key)
                || $key === ''
                || strlen($key) > FirewallBounds::MAX_OBSERVATION_META_STRING
                || strpos($key, "\0") !== false) {
                throw new \InvalidArgumentException('Observation metadata keys must be bounded strings.');
            }

            if (is_string($value)) {
                if (strlen($value) > FirewallBounds::MAX_OBSERVATION_META_STRING
                    || strpos($value, "\0") !== false) {
                    throw new \InvalidArgumentException('Observation metadata strings must be bounded.');
                }

                $clean[$key] = $value;
            } elseif (is_bool($value) || is_int($value) || $value === null) {
                $clean[$key] = $value;
            } else {
                throw new \InvalidArgumentException('Observation metadata values must be scalar or null.');
            }
        }

        if (count($clean) > FirewallBounds::MAX_OBSERVATION_META_KEYS) {
            throw new \InvalidArgumentException('Observation metadata exceeds the key bound.');
        }

        return new self(
            $rule_id,
            $revision,
            $category,
            $severity,
            $confidence,
            $target_source,
            $target_representation,
            $evidence_code,
            $request_id,
            $clean
        );
    }

    /**
     * Manual snake_case check (no regex in the rule engine).
     */
    private static function is_snake_code(string $value): bool
    {
        $length = strlen($value);

        if ($length < 1 || $length > FirewallBounds::MAX_EVIDENCE_CODE_LENGTH) {
            return false;
        }

        for ($i = 0; $i < $length; $i++) {
            $byte  = ord($value[$i]);
            $lower = ($byte >= 97 && $byte <= 122);
            $digit = ($byte >= 48 && $byte <= 57);

            if ($i === 0 && !$lower) {
                return false;
            }

            if (!$lower && !$digit && $value[$i] !== '_') {
                return false;
            }
        }

        return true;
    }

    /**
     * Deterministic dedup/ordering key: same request, rule,
     * target, and evidence collapses to one observation.
     */
    public function dedup_key(): string
    {
        return $this->rule_id . "\0" . $this->revision . "\0" . $this->target_key() . "\0" . $this->evidence_code;
    }

    public function target_key(): string
    {
        return $this->target_source . ':' . $this->target_representation;
    }

    public function rule_id(): string
    {
        return $this->rule_id;
    }

    public function revision(): int
    {
        return $this->revision;
    }

    public function category(): string
    {
        return $this->category;
    }

    public function severity(): string
    {
        return $this->severity;
    }

    public function confidence(): string
    {
        return $this->confidence;
    }

    public function target_source(): string
    {
        return $this->target_source;
    }

    public function target_representation(): string
    {
        return $this->target_representation;
    }

    public function evidence_code(): string
    {
        return $this->evidence_code;
    }

    public function request_id(): string
    {
        return $this->request_id;
    }

    /**
     * @return array<string,bool|int|string|null>
     */
    public function metadata(): array
    {
        return $this->metadata;
    }

    /**
     * Secret-free serialization: identifiers, codes, and shape
     * facts only — safe for diagnostics by construction.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'rule_id'        => $this->rule_id,
            'revision'       => $this->revision,
            'category'       => $this->category,
            'severity'       => $this->severity,
            'confidence'     => $this->confidence,
            'target'         => $this->target_key(),
            'evidence_code'  => $this->evidence_code,
            'request_id'     => $this->request_id,
            'metadata'       => $this->metadata,
        ];
    }
}
