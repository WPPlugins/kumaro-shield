<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Immutable shadow-block simulation outcome (M6.8).
 *
 * Answers one question — "would the modeled future
 * enforcement chain have denied this request?" — while
 * making enforcement unrepresentable: the effective action
 * is always monitor, and construction refuses anything
 * else, so no code path can mistake a shadow result for a
 * block order. SHADOW_RESULT != ENFORCEMENT is structural,
 * not conventional.
 *
 * Aggregates mirror the decision vocabulary (identifiers,
 * codes, counts, maxima, flags) over the eligible
 * observation subset only. No raw values, no payload, no
 * secrets: the evaluator never copies observation metadata
 * here, only rule IDs, categories, and evidence codes.
 */
final class WafShadowResult
{
    public const EFFECTIVE_MONITOR = 'monitor';

    public const REASON_WOULD_BLOCK_EVIDENCE   = 'would_block_evidence';
    public const REASON_NO_OBSERVATIONS        = 'no_shadow_observations';
    public const REASON_INCOMPLETE_INSPECTION  = 'shadow_incomplete_inspection';
    public const REASON_RULE_NOT_ELIGIBLE      = 'shadow_rule_not_eligible';
    public const REASON_INSUFFICIENT_CONFIDENCE = 'shadow_insufficient_confidence';
    public const REASON_CATEGORY_DISABLED      = 'shadow_category_disabled';
    public const REASON_FALSE_POSITIVE_RISK    = 'shadow_false_positive_risk';
    public const REASON_CONTEXT_ADJUSTMENT     = 'shadow_context_adjustment';
    public const REASON_EVIDENCE_NOT_ELIGIBLE  = 'shadow_evidence_not_eligible';
    public const REASON_NO_ELIGIBLE_EVIDENCE   = 'shadow_no_eligible_evidence';
    public const REASON_DISABLED               = 'shadow_disabled';

    /**
     * @var array<int,string>
     */
    private const REASONS = [
        self::REASON_WOULD_BLOCK_EVIDENCE,
        self::REASON_NO_OBSERVATIONS,
        self::REASON_INCOMPLETE_INSPECTION,
        self::REASON_RULE_NOT_ELIGIBLE,
        self::REASON_INSUFFICIENT_CONFIDENCE,
        self::REASON_CATEGORY_DISABLED,
        self::REASON_FALSE_POSITIVE_RISK,
        self::REASON_CONTEXT_ADJUSTMENT,
        self::REASON_EVIDENCE_NOT_ELIGIBLE,
        self::REASON_NO_ELIGIBLE_EVIDENCE,
        self::REASON_DISABLED,
    ];

    /**
     * Maximum eligible rule IDs retained (matches event caps).
     */
    public const MAX_ELIGIBLE_RULE_IDS = 8;

    /**
     * Maximum distinct categories retained.
     */
    public const MAX_ELIGIBLE_CATEGORIES = 8;

    /**
     * Maximum distinct evidence codes retained.
     */
    public const MAX_ELIGIBLE_EVIDENCE_CODES = 16;

    /**
     * @var string
     */
    private $request_id;

    /**
     * @var bool
     */
    private $would_block;

    /**
     * @var string Always monitor (constructor law).
     */
    private $effective_action;

    /**
     * @var string
     */
    private $reason_code;

    /**
     * @var int
     */
    private $policy_version;

    /**
     * @var array<int,string> Bounded eligible rule IDs.
     */
    private $eligible_rule_ids;

    /**
     * @var string Highest severity over eligible evidence, or ''.
     */
    private $highest_severity;

    /**
     * @var string Highest confidence over eligible evidence, or ''.
     */
    private $highest_confidence;

    /**
     * @var bool
     */
    private $inspection_complete;

    /**
     * @var array<int,string> Bounded eligible categories.
     */
    private $categories;

    /**
     * @var array<int,string> Bounded eligible evidence codes.
     */
    private $evidence_codes;

    /**
     * @var bool True when aggregate lists were capped.
     */
    private $event_truncated;

    /**
     * @param array<int,string> $eligible_rule_ids
     * @param array<int,string> $categories
     * @param array<int,string> $evidence_codes
     */
    private function __construct(
        string $request_id,
        bool $would_block,
        string $effective_action,
        string $reason_code,
        int $policy_version,
        array $eligible_rule_ids,
        string $highest_severity,
        string $highest_confidence,
        bool $inspection_complete,
        array $categories,
        array $evidence_codes,
        bool $event_truncated
    ) {
        $this->request_id         = $request_id;
        $this->would_block        = $would_block;
        $this->effective_action   = $effective_action;
        $this->reason_code        = $reason_code;
        $this->policy_version     = $policy_version;
        $this->eligible_rule_ids  = $eligible_rule_ids;
        $this->highest_severity   = $highest_severity;
        $this->highest_confidence = $highest_confidence;
        $this->inspection_complete = $inspection_complete;
        $this->categories         = $categories;
        $this->evidence_codes     = $evidence_codes;
        $this->event_truncated    = $event_truncated;
    }

    /**
     * @param array<array-key,mixed> $eligible_rule_ids Bounded identifiers (validated here).
     * @param array<array-key,mixed> $categories Bounded identifiers (validated here).
     * @param array<array-key,mixed> $evidence_codes Bounded identifiers (validated here).
     *
     * @throws \InvalidArgumentException On malformed results.
     */
    public static function create(
        string $request_id,
        bool $would_block,
        string $effective_action,
        string $reason_code,
        int $policy_version,
        array $eligible_rule_ids,
        string $highest_severity,
        string $highest_confidence,
        bool $inspection_complete,
        array $categories,
        array $evidence_codes,
        bool $event_truncated
    ): self {
        if ($request_id === '' || strlen($request_id) > FirewallBounds::MAX_REQUEST_ID_LENGTH) {
            throw new \InvalidArgumentException('Shadow result request ID is invalid.');
        }

        if ($effective_action !== self::EFFECTIVE_MONITOR) {
            throw new \InvalidArgumentException('Shadow effective action must be monitor.');
        }

        if (!in_array($reason_code, self::REASONS, true)) {
            throw new \InvalidArgumentException('Invalid shadow reason code.');
        }

        if ($policy_version < 1) {
            throw new \InvalidArgumentException('Shadow policy version must be positive.');
        }

        $clean_ids      = self::clean_identifiers($eligible_rule_ids);
        $clean_cats     = self::clean_identifiers($categories);
        $clean_evidence = self::clean_identifiers($evidence_codes);

        if (count($clean_ids) > self::MAX_ELIGIBLE_RULE_IDS
            || count($clean_cats) > self::MAX_ELIGIBLE_CATEGORIES
            || count($clean_evidence) > self::MAX_ELIGIBLE_EVIDENCE_CODES) {
            throw new \InvalidArgumentException('Shadow aggregates exceed their caps.');
        }

        if ($highest_severity !== ''
            && $highest_severity !== WafRule::SEVERITY_HIGH
            && $highest_severity !== WafRule::SEVERITY_MEDIUM
            && $highest_severity !== WafRule::SEVERITY_LOW) {
            throw new \InvalidArgumentException('Invalid shadow severity aggregate.');
        }

        if ($highest_confidence !== ''
            && $highest_confidence !== WafRule::CONFIDENCE_HIGH
            && $highest_confidence !== WafRule::CONFIDENCE_MEDIUM
            && $highest_confidence !== WafRule::CONFIDENCE_LOW) {
            throw new \InvalidArgumentException('Invalid shadow confidence aggregate.');
        }

        return new self(
            $request_id,
            $would_block,
            $effective_action,
            $reason_code,
            $policy_version,
            $clean_ids,
            $highest_severity,
            $highest_confidence,
            $inspection_complete,
            $clean_cats,
            $clean_evidence,
            $event_truncated
        );
    }

    /**
     * Validate one aggregate identifier list into a clean copy.
     *
     * @param array<array-key,mixed> $list
     * @return array<int,string>
     *
     * @throws \InvalidArgumentException On unbounded or mistyped identifiers.
     */
    private static function clean_identifiers(array $list): array
    {
        $clean = [];

        foreach (array_values($list) as $item) {
            if (!is_string($item) || $item === '' || strlen($item) > FirewallBounds::MAX_RULE_ID_LENGTH) {
                throw new \InvalidArgumentException('Shadow aggregate identifiers must be bounded strings.');
            }

            $clean[] = $item;
        }

        return $clean;
    }

    public function request_id(): string
    {
        return $this->request_id;
    }

    public function would_block(): bool
    {
        return $this->would_block;
    }

    public function effective_action(): string
    {
        return $this->effective_action;
    }

    public function reason_code(): string
    {
        return $this->reason_code;
    }

    public function policy_version(): int
    {
        return $this->policy_version;
    }

    /**
     * @return array<int,string>
     */
    public function eligible_rule_ids(): array
    {
        return $this->eligible_rule_ids;
    }

    public function highest_severity(): string
    {
        return $this->highest_severity;
    }

    public function highest_confidence(): string
    {
        return $this->highest_confidence;
    }

    public function inspection_complete(): bool
    {
        return $this->inspection_complete;
    }

    /**
     * @return array<int,string>
     */
    public function categories(): array
    {
        return $this->categories;
    }

    /**
     * @return array<int,string>
     */
    public function evidence_codes(): array
    {
        return $this->evidence_codes;
    }

    public function event_truncated(): bool
    {
        return $this->event_truncated;
    }

    /**
     * Secret-free serialization: identifiers, codes, counts,
     * maxima, flags. No observations copied, no payload.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'request_id'         => $this->request_id,
            'would_block'        => $this->would_block,
            'effective_action'   => $this->effective_action,
            'reason_code'        => $this->reason_code,
            'policy_version'     => $this->policy_version,
            'eligible_rule_ids'  => $this->eligible_rule_ids,
            'highest_severity'   => $this->highest_severity,
            'highest_confidence' => $this->highest_confidence,
            'inspection_complete' => $this->inspection_complete,
            'categories'         => $this->categories,
            'evidence_codes'     => $this->evidence_codes,
            'event_truncated'    => $this->event_truncated,
        ];
    }
}
