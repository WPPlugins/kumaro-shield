<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Explicit inspection completeness with bounded reasons (M6.2).
 *
 * A bare boolean would hide why inspection stopped, so every
 * truncation carries a stable reason code. Multiple reasons form
 * a bounded deduplicated set (cap MAX_COMPLETENESS_REASONS).
 * INSPECTION_INCOMPLETE != MALICIOUS: incompleteness is a
 * coverage statement, never a verdict — and M6.2 blocks nothing.
 */
final class InspectionCompleteness
{
    public const COMPLETE                 = 'complete';
    public const INCOMPLETE_QUERY_LIMIT   = 'incomplete_query_limit';
    public const INCOMPLETE_HEADER_LIMIT  = 'incomplete_header_limit';
    public const INCOMPLETE_BODY_LIMIT    = 'incomplete_body_limit';
    public const INCOMPLETE_PARAMETER_LIMIT = 'incomplete_parameter_limit';
    public const INCOMPLETE_JSON_DEPTH    = 'incomplete_json_depth';
    public const INCOMPLETE_INVALID_ENCODING = 'incomplete_invalid_encoding';
    public const INCOMPLETE_PATH_LIMIT    = 'incomplete_path_limit';
    public const INCOMPLETE_FILE_LIMIT    = 'incomplete_file_limit';

    /**
     * @var array<int,string>
     */
    private const VALID_REASONS = [
        self::INCOMPLETE_QUERY_LIMIT,
        self::INCOMPLETE_HEADER_LIMIT,
        self::INCOMPLETE_BODY_LIMIT,
        self::INCOMPLETE_PARAMETER_LIMIT,
        self::INCOMPLETE_JSON_DEPTH,
        self::INCOMPLETE_INVALID_ENCODING,
        self::INCOMPLETE_PATH_LIMIT,
        self::INCOMPLETE_FILE_LIMIT,
    ];

    /**
     * @var array<int,string>
     */
    private $reasons;

    /**
     * @param array<int,string> $reasons
     */
    private function __construct(array $reasons)
    {
        $this->reasons = $reasons;
    }

    public static function complete(): self
    {
        return new self([]);
    }

    public static function with_reason(string $reason): self
    {
        return self::complete()->and_reason($reason);
    }

    public function and_reason(string $reason): self
    {
        if (!in_array($reason, self::VALID_REASONS, true)) {
            throw new \InvalidArgumentException('Unknown inspection incompleteness reason.');
        }

        if (in_array($reason, $this->reasons, true)) {
            return new self($this->reasons);
        }

        $reasons = $this->reasons;

        if (count($reasons) < FirewallBounds::MAX_COMPLETENESS_REASONS) {
            $reasons[] = $reason;
        }

        return new self($reasons);
    }

    public function merge(InspectionCompleteness $other): self
    {
        $merged = $this;

        foreach ($other->reasons() as $reason) {
            $merged = $merged->and_reason($reason);
        }

        return $merged;
    }

    public function is_complete(): bool
    {
        return $this->reasons === [];
    }

    /**
     * @return array<int,string>
     */
    public function reasons(): array
    {
        return $this->reasons;
    }

    public function status(): string
    {
        return $this->is_complete() ? self::COMPLETE : $this->reasons[0];
    }
}
