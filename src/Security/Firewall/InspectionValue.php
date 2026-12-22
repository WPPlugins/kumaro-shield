<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Bounded ephemeral inspection value (M6.3 foundation).
 *
 * One inspectable scalar drawn from a declared source in a
 * declared representation. Values exist only in memory for the
 * duration of one evaluation: they never enter
 * RequestContext::describe(), observations, events, logs,
 * exceptions, storage, or the network. Text is pre-bounded by
 * the surface builder (never above MAX_PARAMETER_VALUE_BYTES);
 * construction rejects anything longer rather than silently
 * keeping a prefix that a rule could mistake for the whole.
 * Sensitive values never reach this type — the provider
 * withholds them before construction.
 */
final class InspectionValue
{
    /**
     * @var string
     */
    private $source;

    /**
     * @var string
     */
    private $key;

    /**
     * @var string
     */
    private $representation;

    /**
     * @var string
     */
    private $text;

    /**
     * @var bool
     */
    private $truncated;

    /**
     * @var bool
     */
    private $complete;

    private function __construct(
        string $source,
        string $key,
        string $representation,
        string $text,
        bool $truncated,
        bool $complete
    ) {
        $this->source         = $source;
        $this->key            = $key;
        $this->representation = $representation;
        $this->text           = $text;
        $this->truncated      = $truncated;
        $this->complete       = $complete;
    }

    /**
     * @throws \InvalidArgumentException On invalid source,
     *     representation, overlong key/text, or control bytes in
     *     the key identity.
     */
    public static function create(
        string $source,
        string $key,
        string $representation,
        string $text,
        bool $truncated,
        bool $complete
    ): self {
        if (!RequestSource::is_valid($source)) {
            throw new \InvalidArgumentException('Inspection value source is invalid.');
        }

        if (!RequestRepresentation::is_valid($representation)) {
            throw new \InvalidArgumentException('Inspection value representation is invalid.');
        }

        if ($source !== RequestSource::PATH && $representation !== RequestRepresentation::RAW) {
            // Only PATH offers precomputed multi-pass views (M6.2).
            // Every other source arrives server-parsed; running
            // extra decode passes inside rules would be an
            // unbounded-decode loop by another name, so non-PATH
            // values are RAW-only by construction.
            throw new \InvalidArgumentException('Only PATH values may carry non-RAW representations.');
        }

        if (strlen($key) > FirewallBounds::MAX_PARAMETER_KEY_BYTES
            || strpos($key, "\0") !== false) {
            throw new \InvalidArgumentException('Inspection value key is invalid.');
        }

        if (strlen($text) > FirewallBounds::MAX_PARAMETER_VALUE_BYTES) {
            throw new \InvalidArgumentException('Inspection value text exceeds the value bound.');
        }

        return new self($source, $key, $representation, $text, $truncated, $complete);
    }

    public function source(): string
    {
        return $this->source;
    }

    public function key(): string
    {
        return $this->key;
    }

    public function representation(): string
    {
        return $this->representation;
    }

    public function text(): string
    {
        return $this->text;
    }

    public function truncated(): bool
    {
        return $this->truncated;
    }

    public function complete(): bool
    {
        return $this->complete;
    }
}
