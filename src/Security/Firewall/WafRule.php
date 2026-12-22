<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Immutable deterministic WAF rule definition (M6.3 foundation).
 *
 * Evidence specification, never an enforcement order: a rule
 * names what structural evidence to look for, on which declared
 * (source, representation) targets, with what match strategy —
 * and the evaluator turns matches into observations. Rules never
 * block, never mutate, never decide.
 *
 * Severity answers "impact if this shape were a live attack";
 * confidence answers "strength of this structural evidence".
 * BARE_TOKEN_HIGH_CONFIDENCE = PROHIBITED is constructor law:
 * HIGH confidence requires the compound_signal strategy, so a
 * lone keyword, tag, operator, or traversal literal can never be
 * defined into HIGH no matter how suspicious it looks. Titles
 * and descriptions are screened for verdict language, exactly
 * like the M5 definition types.
 */
final class WafRule
{
    public const SEVERITY_HIGH   = 'high';
    public const SEVERITY_MEDIUM = 'medium';
    public const SEVERITY_LOW    = 'low';

    public const CONFIDENCE_HIGH   = 'high';
    public const CONFIDENCE_MEDIUM = 'medium';
    public const CONFIDENCE_LOW    = 'low';

    public const RISK_LOW    = 'low';
    public const RISK_MEDIUM = 'medium';
    public const RISK_HIGH   = 'high';

    public const STRATEGY_TOKEN_SEQUENCE        = 'token_sequence';
    public const STRATEGY_SUBSTRING_COMBINATION = 'substring_combination';
    public const STRATEGY_PARSER_CONDITION      = 'parser_condition';
    public const STRATEGY_COMPOUND_SIGNAL       = 'compound_signal';

    public const CAPABILITY_MONITOR_ONLY  = 'monitor_only';
    public const CAPABILITY_BLOCK_CAPABLE = 'block_capable';

    /**
     * @var array<int,string>
     */
    private static $verdict_fragments = [
        'confirmed',
        'infected',
        'compromised',
        'backdoor',
        'definitely malicious',
        'remove immediately',
        'site is hacked',
    ];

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
    private $title;

    /**
     * @var string
     */
    private $description;

    /**
     * @var string
     */
    private $severity;

    /**
     * @var string
     */
    private $confidence;

    /**
     * @var array<int,array{source:string,representation:string}>
     */
    private $inspection_targets;

    /**
     * @var string
     */
    private $match_strategy;

    /**
     * @var string
     */
    private $action_capability;

    /**
     * @var string
     */
    private $provenance;

    /**
     * @var string
     */
    private $false_positive_risk;

    /**
     * @param array<int,array{source:string,representation:string}> $inspection_targets
     */
    private function __construct(
        string $rule_id,
        int $revision,
        string $category,
        string $title,
        string $description,
        string $severity,
        string $confidence,
        array $inspection_targets,
        string $match_strategy,
        string $action_capability,
        string $provenance,
        string $false_positive_risk
    ) {
        $this->rule_id             = $rule_id;
        $this->revision            = $revision;
        $this->category            = $category;
        $this->title               = $title;
        $this->description         = $description;
        $this->severity            = $severity;
        $this->confidence          = $confidence;
        $this->inspection_targets  = $inspection_targets;
        $this->match_strategy      = $match_strategy;
        $this->action_capability   = $action_capability;
        $this->provenance          = $provenance;
        $this->false_positive_risk = $false_positive_risk;
    }

    /**
     * @param array<array-key,mixed> $inspection_targets Declared
     *     (source, representation) pairs (validated here).
     *
     * @throws \InvalidArgumentException On malformed definitions.
     */
    public static function create(
        string $rule_id,
        int $revision,
        string $category,
        string $title,
        string $description,
        string $severity,
        string $confidence,
        array $inspection_targets,
        string $match_strategy,
        string $action_capability,
        string $provenance,
        string $false_positive_risk
    ): self {
        if (!self::is_dotted_id($rule_id)) {
            throw new \InvalidArgumentException('Rule ID must be a bounded dotted machine identifier.');
        }

        if ($revision < 1) {
            throw new \InvalidArgumentException('Rule revision must be positive.');
        }

        foreach (['title' => $title, 'description' => $description] as $name => $value) {
            if ($value === ''
                || strlen($value) > FirewallBounds::MAX_RULE_TEXT_LENGTH
                || strpos($value, "\0") !== false) {
                throw new \InvalidArgumentException('Rule ' . $name . ' must be bounded human rationale.'); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            }

            foreach (self::$verdict_fragments as $fragment) {
                if (stripos($value, $fragment) !== false) {
                    throw new \InvalidArgumentException(
                        'Rule ' . $name . ' must not use verdict language.' // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    );
                }
            }
        }

        WafCategory::assert_valid($category);

        if ($severity !== self::SEVERITY_HIGH
            && $severity !== self::SEVERITY_MEDIUM
            && $severity !== self::SEVERITY_LOW) {
            throw new \InvalidArgumentException('Invalid rule severity.');
        }

        if ($confidence !== self::CONFIDENCE_HIGH
            && $confidence !== self::CONFIDENCE_MEDIUM
            && $confidence !== self::CONFIDENCE_LOW) {
            throw new \InvalidArgumentException('Invalid rule confidence.');
        }

        if ($match_strategy !== self::STRATEGY_TOKEN_SEQUENCE
            && $match_strategy !== self::STRATEGY_SUBSTRING_COMBINATION
            && $match_strategy !== self::STRATEGY_PARSER_CONDITION
            && $match_strategy !== self::STRATEGY_COMPOUND_SIGNAL) {
            throw new \InvalidArgumentException('Invalid rule match strategy.');
        }

        if ($confidence === self::CONFIDENCE_HIGH && $match_strategy !== self::STRATEGY_COMPOUND_SIGNAL) {
            // BARE_TOKEN_HIGH_CONFIDENCE = PROHIBITED: only a
            // multi-signal compound may claim high-strength
            // evidence. Token sequences, substring combinations,
            // and single parser conditions top out at MEDIUM no
            // matter how alarming one literal looks.
            throw new \InvalidArgumentException('High confidence requires the compound-signal strategy.');
        }

        if ($action_capability !== self::CAPABILITY_MONITOR_ONLY
            && $action_capability !== self::CAPABILITY_BLOCK_CAPABLE) {
            throw new \InvalidArgumentException('Invalid rule action capability.');
        }

        if ($provenance !== WafProvenance::BUILTIN) {
            throw new \InvalidArgumentException('Only builtin provenance is admitted in v1.');
        }

        if ($false_positive_risk !== self::RISK_LOW
            && $false_positive_risk !== self::RISK_MEDIUM
            && $false_positive_risk !== self::RISK_HIGH) {
            throw new \InvalidArgumentException('Invalid rule false-positive risk.');
        }

        $clean_targets = [];

        foreach (array_values($inspection_targets) as $target) {
            if (!is_array($target)
                || !isset($target['source'], $target['representation'])
                || !is_string($target['source'])
                || !is_string($target['representation'])) {
                throw new \InvalidArgumentException('Inspection targets must be source/representation pairs.');
            }

            if (!RequestSource::is_valid($target['source'])
                || !RequestRepresentation::is_valid($target['representation'])) {
                throw new \InvalidArgumentException('Inspection target uses unknown source or representation.');
            }

            if ($target['source'] !== RequestSource::PATH
                && $target['representation'] !== RequestRepresentation::RAW) {
                // Only PATH ships precomputed multi-pass views.
                // Anything else would silently re-decode inside a
                // rule, so the type refuses to declare it.
                throw new \InvalidArgumentException('Only PATH targets may use non-RAW representations.');
            }

            $clean_targets[] = [
                'source'         => $target['source'],
                'representation' => $target['representation'],
            ];
        }

        if ($clean_targets === [] || count($clean_targets) > FirewallBounds::MAX_INSPECTION_TARGETS) {
            throw new \InvalidArgumentException('Rules must declare 1-12 inspection targets.');
        }

        return new self(
            $rule_id,
            $revision,
            $category,
            $title,
            $description,
            $severity,
            $confidence,
            $clean_targets,
            $match_strategy,
            $action_capability,
            $provenance,
            $false_positive_risk
        );
    }

    /**
     * Manual dotted-ID check (no regex in the rule engine — not
     * even for static validation).
     */
    private static function is_dotted_id(string $value): bool
    {
        $length = strlen($value);

        if ($length < 1 || $length > FirewallBounds::MAX_RULE_ID_LENGTH) {
            return false;
        }

        $segment_length = 0;

        for ($i = 0; $i < $length; $i++) {
            $char = $value[$i];

            if ($char === '.') {
                if ($segment_length === 0) {
                    return false;
                }

                $segment_length = 0;

                continue;
            }

            $byte  = ord($char);
            $lower = ($byte >= 97 && $byte <= 122);
            $digit = ($byte >= 48 && $byte <= 57);

            if ($i === 0 && !$lower) {
                return false;
            }

            if (!$lower && !$digit && $char !== '_') {
                return false;
            }

            $segment_length++;
        }

        return $segment_length > 0;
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

    public function title(): string
    {
        return $this->title;
    }

    public function description(): string
    {
        return $this->description;
    }

    public function severity(): string
    {
        return $this->severity;
    }

    public function confidence(): string
    {
        return $this->confidence;
    }

    /**
     * @return array<int,array{source:string,representation:string}>
     */
    public function inspection_targets(): array
    {
        return $this->inspection_targets;
    }

    public function match_strategy(): string
    {
        return $this->match_strategy;
    }

    public function action_capability(): string
    {
        return $this->action_capability;
    }

    public function provenance(): string
    {
        return $this->provenance;
    }

    public function false_positive_risk(): string
    {
        return $this->false_positive_risk;
    }
}
