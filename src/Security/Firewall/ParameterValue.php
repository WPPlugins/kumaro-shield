<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Bounded ephemeral parameter-value view (M6.2).
 *
 * Values are inspected within MAX_PARAMETER_VALUE_BYTES; anything
 * longer is truncated with an explicit flag so no consumer can
 * mistake a prefix for the whole value. Non-scalar input (hostile
 * nested arrays where a scalar was expected) becomes a bounded
 * non-scalar state with empty text — never a fatal, never a deep
 * traversal. This view is ephemeral inspection surface for future
 * rules; RequestContext retains keys and shapes, not values.
 */
final class ParameterValue
{
    /**
     * @var string
     */
    private $text;

    /**
     * @var bool
     */
    private $truncated;

    /**
     * @var int
     */
    private $original_length;

    /**
     * @var bool
     */
    private $is_scalar;

    private function __construct(string $text, bool $truncated, int $original_length, bool $is_scalar)
    {
        $this->text            = $text;
        $this->truncated       = $truncated;
        $this->original_length = $original_length;
        $this->is_scalar       = $is_scalar;
    }

    /**
     * @param mixed $raw Untrusted parameter value.
     */
    public static function from_raw($raw): self
    {
        return self::from_raw_with_limit($raw, FirewallBounds::MAX_PARAMETER_VALUE_BYTES);
    }

    /**
     * @param mixed $raw Untrusted parameter value.
     *
     * @throws \InvalidArgumentException On non-positive limits.
     */
    public static function from_raw_with_limit($raw, int $limit): self
    {
        if ($limit < 1) {
            throw new \InvalidArgumentException('Parameter value limits must be positive.');
        }

        if (is_array($raw) || is_object($raw)) {
            return new self('', false, 0, false);
        }

        if (is_bool($raw)) {
            $text = $raw ? '1' : '0';
        } elseif ($raw === null) {
            return new self('', false, 0, true);
        } elseif (is_scalar($raw)) {
            $text = (string) $raw;
        } else {
            return new self('', false, 0, false);
        }

        $length = strlen($text);

        if ($length <= $limit) {
            return new self($text, false, $length, true);
        }

        return new self(self::truncate_utf8($text, $limit), true, $length, true);
    }

    /**
     * Byte-truncate while keeping valid UTF-8 tail behavior.
     */
    private static function truncate_utf8(string $text, int $limit): string
    {
        $cut = substr($text, 0, $limit);

        while ($cut !== '' && preg_match('//u', $cut) !== 1) {
            $cut = substr($cut, 0, -1);
        }

        return $cut;
    }

    public function text(): string
    {
        return $this->text;
    }

    public function truncated(): bool
    {
        return $this->truncated;
    }

    public function original_length(): int
    {
        return $this->original_length;
    }

    public function is_scalar(): bool
    {
        return $this->is_scalar;
    }
}
