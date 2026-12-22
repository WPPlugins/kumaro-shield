<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Cookie presence view (M6.2).
 *
 * Cookie values — sessions, nonces, preferences that fingerprint
 * users — are never retained. Only names (bounded), presence, and
 * counts enter the context. One nesting level is flattened
 * (`prefs[x]`); anything deeper is counted, not traversed.
 */
final class CookieView
{
    /**
     * @var int
     */
    private $count;

    /**
     * @var array<int,string>
     */
    private $names;

    /**
     * @var bool
     */
    private $names_truncated;

    /**
     * @var bool
     */
    private $has_nested;

    /**
     * @param array<int,string> $names
     */
    public function __construct(int $count, array $names, bool $names_truncated, bool $has_nested)
    {
        $this->count           = $count;
        $this->names           = $names;
        $this->names_truncated = $names_truncated;
        $this->has_nested      = $has_nested;
    }

    public static function empty(): self
    {
        return new self(0, [], false, false);
    }

    /**
     * @param mixed $cookies Untrusted $_COOKIE-shaped array.
     * @return array{view:CookieView,completeness:InspectionCompleteness}
     */
    public static function from_array_with_completeness($cookies, InspectionBudget $budget): array
    {
        $completeness = InspectionCompleteness::complete();

        if ($cookies === null || $cookies === []) {
            return ['view' => self::empty(), 'completeness' => $completeness];
        }

        if (!is_array($cookies)) {
            return [
                'view'         => self::empty(),
                'completeness' => $completeness->and_reason(InspectionCompleteness::INCOMPLETE_INVALID_ENCODING),
            ];
        }

        $names   = [];
        $count   = 0;
        $nested  = false;
        $cap     = FirewallBounds::MAX_COOKIE_NAMES_RECORDED;

        foreach ($cookies as $name => $value) {
            if ($count >= $budget->max_parameter_count()) {
                $completeness = $completeness->and_reason(InspectionCompleteness::INCOMPLETE_PARAMETER_LIMIT);
                break;
            }

            // PHP array keys are int|string by engine guarantee; the
            // cast below normalizes both to string names.
            $count++;

            if (is_array($value)) {
                $nested = true;

                foreach (array_keys($value) as $sub) {
                    $flat = (string) $name . '[' . (string) $sub . ']';

                    if (count($names) < $cap) {
                        $names[] = self::bound_name($flat);
                    }
                }

                continue;
            }

            if (count($names) < $cap) {
                $names[] = self::bound_name((string) $name);
            }
        }

        return [
            'view'         => new self($count, $names, $count > $cap, $nested),
            'completeness' => $completeness,
        ];
    }

    private static function bound_name(string $name): string
    {
        $clean = preg_replace('/[\x00-\x1F\x7F]/', '', $name);

        if (!is_string($clean)) {
            return '';
        }

        if (strlen($clean) > FirewallBounds::MAX_PARAMETER_KEY_BYTES) {
            // Non-empty subject with a positive limit: truncation
            // cannot fail, so the prefix is used directly.
            return substr($clean, 0, FirewallBounds::MAX_PARAMETER_KEY_BYTES);
        }

        return $clean;
    }

    public function count(): int
    {
        return $this->count;
    }

    /**
     * @return array<int,string> Bounded cookie names (no values).
     */
    public function names(): array
    {
        return $this->names;
    }

    public function names_truncated(): bool
    {
        return $this->names_truncated;
    }

    public function has_nested(): bool
    {
        return $this->has_nested;
    }
}
