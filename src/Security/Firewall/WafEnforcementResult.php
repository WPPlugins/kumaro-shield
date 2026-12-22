<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Immutable enforcement evaluation outcome (M6.10).
 *
 * Records whether the exact authorized tuple matched —
 * nothing more. `should_block = true` is a computed
 * recommendation value, not an executed denial: no
 * response was written to produce it, and producing it
 * writes no response. Aggregates are identifiers, codes,
 * and maxima only; no payload, no secrets.
 */
final class WafEnforcementResult
{
    public const REASON_SHOULD_BLOCK_EVIDENCE = 'should_block_evidence';
    public const REASON_MODE_OFF              = 'enforcement_mode_off';
    public const REASON_NO_OBSERVATIONS       = 'enforcement_no_observations';
    public const REASON_REQUEST_MISMATCH      = 'enforcement_request_mismatch';
    public const REASON_INCOMPLETE_INSPECTION = 'enforcement_incomplete_inspection';
    public const REASON_REVISION_MISMATCH     = 'enforcement_revision_mismatch';
    public const REASON_SOURCE_MISMATCH       = 'enforcement_source_mismatch';
    public const REASON_REPRESENTATION_MISMATCH = 'enforcement_representation_mismatch';
    public const REASON_EVIDENCE_MISMATCH     = 'enforcement_evidence_mismatch';
    public const REASON_INSUFFICIENT_CONFIDENCE = 'enforcement_insufficient_confidence';
    public const REASON_CATEGORY_MISMATCH     = 'enforcement_category_mismatch';
    public const REASON_CONTEXT_ADJUSTMENT    = 'enforcement_context_adjustment';
    public const REASON_FALSE_POSITIVE_RISK   = 'enforcement_false_positive_risk';
    public const REASON_OPTIONS_PREFLIGHT     = 'enforcement_options_preflight';
    public const REASON_NO_ELIGIBLE_EVIDENCE  = 'enforcement_no_eligible_evidence';

    /**
     * Maximum eligible evidence codes retained (matches event caps).
     */
    public const MAX_EVIDENCE_CODES = 16;

    /**
     * @var array<int,string>
     */
    private const REASONS = [
        self::REASON_SHOULD_BLOCK_EVIDENCE,
        self::REASON_MODE_OFF,
        self::REASON_NO_OBSERVATIONS,
        self::REASON_REQUEST_MISMATCH,
        self::REASON_INCOMPLETE_INSPECTION,
        self::REASON_REVISION_MISMATCH,
        self::REASON_SOURCE_MISMATCH,
        self::REASON_REPRESENTATION_MISMATCH,
        self::REASON_EVIDENCE_MISMATCH,
        self::REASON_INSUFFICIENT_CONFIDENCE,
        self::REASON_CATEGORY_MISMATCH,
        self::REASON_CONTEXT_ADJUSTMENT,
        self::REASON_FALSE_POSITIVE_RISK,
        self::REASON_OPTIONS_PREFLIGHT,
        self::REASON_NO_ELIGIBLE_EVIDENCE,
    ];

    /**
     * @var string
     */
    private $request_id;

    /**
     * @var bool
     */
    private $should_block;

    /**
     * @var string
     */
    private $reason_code;

    /**
     * @var string
     */
    private $authorized_rule_id;

    /**
     * @var int
     */
    private $authorized_revision;

    /**
     * @var int Monitor decision-vocabulary version in force
     *     (WafPolicy::POLICY_VERSION). Enforcement owns no
     *     separate policy object in M6.10; this records the
     *     vocabulary world the companion decision used.
     */
    private $policy_version;

    /**
     * @var int
     */
    private $authorization_version;

    /**
     * @var string
     */
    private $category;

    /**
     * @var string Highest confidence over eligible evidence, or ''.
     */
    private $highest_confidence;

    /**
     * @var string Highest severity over eligible evidence, or ''.
     */
    private $highest_severity;

    /**
     * @var bool
     */
    private $inspection_complete;

    /**
     * @var array<int,string> Bounded eligible evidence codes.
     */
    private $evidence_codes;

    /**
     * @param array<int,string> $evidence_codes Validated clean list.
     */
    private function __construct(
        string $request_id,
        bool $should_block,
        string $reason_code,
        string $authorized_rule_id,
        int $authorized_revision,
        int $policy_version,
        int $authorization_version,
        string $category,
        string $highest_confidence,
        string $highest_severity,
        bool $inspection_complete,
        array $evidence_codes
    ) {
        $this->request_id           = $request_id;
        $this->should_block         = $should_block;
        $this->reason_code          = $reason_code;
        $this->authorized_rule_id   = $authorized_rule_id;
        $this->authorized_revision  = $authorized_revision;
        $this->policy_version       = $policy_version;
        $this->authorization_version = $authorization_version;
        $this->category             = $category;
        $this->highest_confidence   = $highest_confidence;
        $this->highest_severity     = $highest_severity;
        $this->inspection_complete  = $inspection_complete;
        $this->evidence_codes       = $evidence_codes;
    }

    /**
     * @param array<array-key,mixed> $evidence_codes Bounded identifiers (validated here).
     *
     * @throws \InvalidArgumentException On malformed results.
     */
    public static function create(
        string $request_id,
        bool $should_block,
        string $reason_code,
        string $authorized_rule_id,
        int $authorized_revision,
        int $policy_version,
        int $authorization_version,
        string $category,
        string $highest_confidence,
        string $highest_severity,
        bool $inspection_complete,
        array $evidence_codes = []
    ): self {
        if ($request_id === '' || strlen($request_id) > FirewallBounds::MAX_REQUEST_ID_LENGTH) {
            throw new \InvalidArgumentException('Enforcement result request ID is invalid.');
        }

        if (!in_array($reason_code, self::REASONS, true)) {
            throw new \InvalidArgumentException('Invalid enforcement reason code.');
        }

        if ($authorized_rule_id === '' || strlen($authorized_rule_id) > FirewallBounds::MAX_RULE_ID_LENGTH) {
            throw new \InvalidArgumentException('Enforcement authorized rule ID is invalid.');
        }

        if ($authorized_revision < 1) {
            throw new \InvalidArgumentException('Enforcement authorized revision must be positive.');
        }

        if ($policy_version < 1 || $authorization_version < 1) {
            throw new \InvalidArgumentException('Enforcement versions must be positive.');
        }

        WafCategory::assert_valid($category);

        if ($highest_confidence !== ''
            && $highest_confidence !== WafRule::CONFIDENCE_HIGH
            && $highest_confidence !== WafRule::CONFIDENCE_MEDIUM
            && $highest_confidence !== WafRule::CONFIDENCE_LOW) {
            throw new \InvalidArgumentException('Invalid enforcement confidence aggregate.');
        }

        if ($highest_severity !== ''
            && $highest_severity !== WafRule::SEVERITY_HIGH
            && $highest_severity !== WafRule::SEVERITY_MEDIUM
            && $highest_severity !== WafRule::SEVERITY_LOW) {
            throw new \InvalidArgumentException('Invalid enforcement severity aggregate.');
        }

        $clean_codes = [];

        foreach (array_values($evidence_codes) as $code) {
            if (!is_string($code)
                || $code === ''
                || strlen($code) > FirewallBounds::MAX_EVIDENCE_CODE_LENGTH) {
                throw new \InvalidArgumentException('Enforcement evidence codes must be bounded strings.');
            }

            if (!in_array($code, $clean_codes, true)) {
                $clean_codes[] = $code;
            }
        }

        if (count($clean_codes) > self::MAX_EVIDENCE_CODES) {
            throw new \InvalidArgumentException('Enforcement evidence codes exceed their cap.');
        }

        return new self(
            $request_id,
            $should_block,
            $reason_code,
            $authorized_rule_id,
            $authorized_revision,
            $policy_version,
            $authorization_version,
            $category,
            $highest_confidence,
            $highest_severity,
            $inspection_complete,
            $clean_codes
        );
    }

    public function request_id(): string
    {
        return $this->request_id;
    }

    public function should_block(): bool
    {
        return $this->should_block;
    }

    public function reason_code(): string
    {
        return $this->reason_code;
    }

    public function authorized_rule_id(): string
    {
        return $this->authorized_rule_id;
    }

    public function authorized_revision(): int
    {
        return $this->authorized_revision;
    }

    public function policy_version(): int
    {
        return $this->policy_version;
    }

    public function authorization_version(): int
    {
        return $this->authorization_version;
    }

    public function category(): string
    {
        return $this->category;
    }

    public function highest_confidence(): string
    {
        return $this->highest_confidence;
    }

    public function highest_severity(): string
    {
        return $this->highest_severity;
    }

    public function inspection_complete(): bool
    {
        return $this->inspection_complete;
    }

    /**
     * @return array<int,string>
     */
    public function evidence_codes(): array
    {
        return $this->evidence_codes;
    }

    /**
     * Secret-free serialization: identifiers, codes, flags.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'request_id'           => $this->request_id,
            'should_block'         => $this->should_block,
            'reason_code'          => $this->reason_code,
            'authorized_rule_id'   => $this->authorized_rule_id,
            'authorized_revision'  => $this->authorized_revision,
            'policy_version'       => $this->policy_version,
            'authorization_version' => $this->authorization_version,
            'category'             => $this->category,
            'highest_confidence'   => $this->highest_confidence,
            'highest_severity'     => $this->highest_severity,
            'inspection_complete'  => $this->inspection_complete,
            'evidence_codes'       => $this->evidence_codes,
        ];
    }
}
