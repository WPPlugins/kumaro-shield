<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Bounded allowlisted header view (M6.2).
 *
 * Only headers on the allowlist are recorded, each truncated to
 * MAX_HEADER_VALUE_BYTES, with total bytes capped at
 * MAX_HEADER_BYTES_INSPECTED — exhaustion stops boundedly with an
 * incomplete-header reason. Sensitive headers (authorization,
 * cookie, proxy credentials, token-shaped names) are never stored:
 * at most presence is recorded. Values carrying CR/LF/control
 * characters are dropped and flagged, never reflected.
 */
final class HeaderView
{
    /**
     * @var array<int,string> Lowercase safe-to-record header names.
     */
    private const ALLOWLIST = [
        'accept',
        'accept-encoding',
        'accept-language',
        'content-length',
        'content-type',
        'dnt',
        'host',
        'origin',
        'referer',
        'upgrade-insecure-requests',
        'user-agent',
        'x-requested-with',
    ];

    /**
     * @var array<int,string> Lowercase names recorded as presence only.
     */
    private const SENSITIVE = [
        'authorization',
        'cookie',
        'cookie2',
        'proxy-authenticate',
        'proxy-authorization',
        'set-cookie',
        'set-cookie2',
        'x-csrf-token',
        'x-xsrf-token',
        'x-auth-token',
        'x-api-key',
    ];

    /**
     * @var array<string,string>
     */
    private $values;

    /**
     * @var array<string,bool>
     */
    private $sensitive_present;

    /**
     * @var int
     */
    private $bytes_inspected;

    /**
     * @var bool
     */
    private $has_invalid;

    /**
     * @param array<string,string> $values
     * @param array<string,bool>   $sensitive_present
     */
    public function __construct(array $values, array $sensitive_present, int $bytes_inspected, bool $has_invalid)
    {
        $this->values            = $values;
        $this->sensitive_present = $sensitive_present;
        $this->bytes_inspected   = $bytes_inspected;
        $this->has_invalid       = $has_invalid;
    }

    public static function empty(): self
    {
        return new self([], [], 0, false);
    }

    /**
     * Build from a normalized name → raw value map. Callers pass
     * server-derived headers; superglobal access lives only in the
     * adapter, never here.
     *
     * @param array<mixed,mixed> $headers Lowercase name → untrusted value.
     * @return array{view:HeaderView,completeness:InspectionCompleteness}
     */
    public static function from_map_with_completeness(array $headers, InspectionBudget $budget): array
    {
        $completeness      = InspectionCompleteness::complete();
        $values            = [];
        $sensitive_present = [];
        $bytes             = 0;
        $has_invalid       = false;
        $recorded          = 0;

        foreach ($headers as $name => $value) {
            if (!is_string($name)) {
                continue;
            }

            $lower = strtolower($name);

            if (in_array($lower, self::SENSITIVE, true)) {
                $sensitive_present[$lower] = true;
                continue;
            }

            if (strpos($lower, 'token') !== false || strpos($lower, 'secret') !== false
                || strpos($lower, 'api_key') !== false || strpos($lower, 'apikey') !== false) {
                $sensitive_present[$lower] = true;
                continue;
            }

            if (!in_array($lower, self::ALLOWLIST, true)) {
                continue;
            }

            if (!is_string($value)) {
                $has_invalid = true;
                continue;
            }

            if (preg_match('/[\x00-\x1F\x7F]/', $value) === 1) {
                $has_invalid = true;
                continue;
            }

            if ($recorded >= FirewallBounds::MAX_HEADERS_RECORDED) {
                $completeness = $completeness->and_reason(InspectionCompleteness::INCOMPLETE_HEADER_LIMIT);
                break;
            }

            $kept = $value;

            if (strlen($kept) > FirewallBounds::MAX_HEADER_VALUE_BYTES) {
                // Non-empty subject with a positive limit: the
                // prefix is used directly.
                $kept = substr($kept, 0, FirewallBounds::MAX_HEADER_VALUE_BYTES);
            }

            // Budget counts inspected bytes (pre-truncation): a
            // flood of overlong values exhausts inspection even
            // though only prefixes are retained.
            if ($bytes + strlen($value) > $budget->max_header_bytes()) {
                $completeness = $completeness->and_reason(InspectionCompleteness::INCOMPLETE_HEADER_LIMIT);
                break;
            }

            $bytes += strlen($value);
            $values[$lower] = $kept;
            $recorded++;
        }

        return [
            'view'         => new self($values, $sensitive_present, $bytes, $has_invalid),
            'completeness' => $completeness,
        ];
    }

    /**
     * Whether the Authorization value (or any credential header) is
     * retained anywhere in this view. Always false by construction.
     */
    public function retains_authorization_value(): bool
    {
        return false;
    }

    public function authorization_present(): bool
    {
        return isset($this->sensitive_present['authorization']);
    }

    /**
     * @return array<string,string> Allowlisted truncated values only.
     */
    public function values(): array
    {
        return $this->values;
    }

    /**
     * @return array<string,bool> Sensitive header presence flags only.
     */
    public function sensitive_present(): array
    {
        return $this->sensitive_present;
    }

    public function bytes_inspected(): int
    {
        return $this->bytes_inspected;
    }

    public function has_invalid(): bool
    {
        return $this->has_invalid;
    }
}
