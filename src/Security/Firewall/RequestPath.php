<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Immutable raw + normalized path views (M6.2).
 *
 * The raw/request representation, the first-pass normalized
 * inspection path, and the bounded second-pass shape travel
 * together so later rules can compare them instead of trusting
 * any single view. Constructed only through from_raw() (string
 * input) or invalid() (hostile non-string input); the constructor
 * itself is fw-internal but public for the normalizer's use.
 */
final class RequestPath
{
    /**
     * @var string
     */
    private $raw;

    /**
     * @var string
     */
    private $normalized;

    /**
     * @var string
     */
    private $second_pass;

    /**
     * @var bool
     */
    private $valid;

    /**
     * @var bool
     */
    private $had_encoded;

    /**
     * @var bool
     */
    private $has_invalid_encoding;

    /**
     * @var bool
     */
    private $has_null_byte;

    /**
     * @var bool
     */
    private $has_control_chars;

    /**
     * @var bool
     */
    private $was_truncated;

    /**
     * @var bool
     */
    private $utf8_valid;

    public function __construct(
        string $raw,
        string $normalized,
        string $second_pass,
        bool $valid,
        bool $had_encoded,
        bool $has_invalid_encoding,
        bool $has_null_byte,
        bool $has_control_chars,
        bool $was_truncated,
        bool $utf8_valid
    ) {
        $this->raw                  = $raw;
        $this->normalized           = $normalized;
        $this->second_pass          = $second_pass;
        $this->valid                = $valid;
        $this->had_encoded          = $had_encoded;
        $this->has_invalid_encoding = $has_invalid_encoding;
        $this->has_null_byte        = $has_null_byte;
        $this->has_control_chars    = $has_control_chars;
        $this->was_truncated        = $was_truncated;
        $this->utf8_valid           = $utf8_valid;
    }

    /**
     * @param mixed $raw Untrusted path input.
     */
    public static function from_raw($raw): self
    {
        if (!is_string($raw)) {
            return self::invalid();
        }

        return PathNormalizer::normalize($raw);
    }

    public static function invalid(): self
    {
        return new self('', '', '', false, false, true, false, false, false, true);
    }

    public function raw(): string
    {
        return $this->raw;
    }

    public function normalized(): string
    {
        return $this->normalized;
    }

    public function second_pass(): string
    {
        return $this->second_pass;
    }

    public function is_valid(): bool
    {
        return $this->valid;
    }

    public function had_encoded(): bool
    {
        return $this->had_encoded;
    }

    public function has_invalid_encoding(): bool
    {
        return $this->has_invalid_encoding;
    }

    public function has_null_byte(): bool
    {
        return $this->has_null_byte;
    }

    public function has_control_chars(): bool
    {
        return $this->has_control_chars;
    }

    public function was_truncated(): bool
    {
        return $this->was_truncated;
    }

    public function utf8_valid(): bool
    {
        return $this->utf8_valid;
    }
}
