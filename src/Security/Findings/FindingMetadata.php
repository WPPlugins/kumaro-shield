<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

/**
 * Bounded finding metadata (M5.9 foundation).
 *
 * A flat string-keyed map of detector context (offsets, set
 * versions, component identity, reference identity) carried
 * alongside the finding for review. It is evidence detail, never
 * identity: nothing here participates in the fingerprint.
 *
 * Bounds (fail-closed at construction): at most 32 keys, keys are
 * bounded snake_case (1-64 chars), values are scalar or null with
 * strings capped at 512 chars, no nested structures, no source
 * snippets, no absolute paths. JSON is the only storage encoding
 * (never PHP serialization).
 */
final class FindingMetadata
{
    public const MAX_KEYS          = 32;
    public const MAX_KEY_LENGTH    = 64;
    public const MAX_STRING_LENGTH = 512;

    /**
     * Fragments that prove a value carries captured source rather
     * than detector context. Screened case-insensitively in every
     * string value at construction.
     *
     * @var string[]
     */
    private static $source_fragments = [
        '<?php',
        '<script',
        '$_GET',
        '$_POST',
        '$_REQUEST',
        '$_COOKIE',
    ];

    /**
     * @var array<string,string|int|float|bool|null>
     */
    private $values;

    /**
     * @param array<array-key,mixed> $values
     * @throws \InvalidArgumentException On unbounded metadata.
     */
    public static function create(array $values): self
    {
        if (count($values) > self::MAX_KEYS) {
            throw new \InvalidArgumentException('Finding metadata carries at most 32 keys.');
        }

        $clean = [];

        foreach ($values as $key => $value) {
            if (!is_string($key)
                || $key === ''
                || strlen($key) > self::MAX_KEY_LENGTH
                || strpos($key, "\0") !== false
                || !self::is_snake_key($key)) {
                throw new \InvalidArgumentException('Finding metadata keys must be bounded snake_case.');
            }

            if (is_string($value)) {
                if (strlen($value) > self::MAX_STRING_LENGTH || strpos($value, "\0") !== false) {
                    throw new \InvalidArgumentException('Finding metadata strings must be bounded.');
                }

                foreach (self::$source_fragments as $fragment) {
                    if (stripos($value, $fragment) !== false) {
                        throw new \InvalidArgumentException('Finding metadata must not carry source content.');
                    }
                }

                $clean[$key] = $value;

                continue;
            }

            if (is_int($value) || is_float($value) || is_bool($value) || $value === null) {
                $clean[$key] = $value;

                continue;
            }

            throw new \InvalidArgumentException('Finding metadata values must be scalar or null.');
        }

        $instance = new self();
        $instance->values = $clean;

        return $instance;
    }

    public static function empty(): self
    {
        $instance = new self();
        $instance->values = [];

        return $instance;
    }

    private function __construct()
    {
    }

    /**
     * @return array<string,string|int|float|bool|null>
     */
    public function values(): array
    {
        return $this->values;
    }

    public function count(): int
    {
        return count($this->values);
    }

    private static function is_snake_key(string $value): bool
    {
        $length = strlen($value);

        for ($i = 0; $i < $length; $i++) {
            $byte  = ord($value[$i]);
            $lower = ($byte >= 97 && $byte <= 122);
            $digit = ($byte >= 48 && $byte <= 57);

            if ($i === 0) {
                if (!$lower) {
                    return false;
                }

                continue;
            }

            if (!$lower && !$digit && $value[$i] !== '_') {
                return false;
            }
        }

        return $length > 0;
    }
}
