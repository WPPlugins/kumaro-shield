<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

use Kumaro\Shield\Security\Scanner\Filesystem\ScanZone;

/**
 * Scan authority scope (M5.3 foundation).
 *
 * FULL means one ABSPATH traversal with zone classification (never
 * overlapping duplicate walks). ZONE means the configured subtree
 * root(s) of exactly one zone. COMPONENT and multi-root zones are
 * deferred: the single-chain cursor cannot express them yet, so the
 * runner fails closed rather than guessing. Scopes resolve through
 * trusted server-side configuration — never request paths.
 */
final class ScanScope
{
    public const TYPE_FULL = 'full';
    public const TYPE_ZONE = 'zone';

    /**
     * @var string
     */
    private $type;

    /**
     * @var string|null
     */
    private $zone;

    private function __construct(string $type, ?string $zone)
    {
        $this->type = $type;
        $this->zone = $zone;
    }

    public static function full(): self
    {
        return new self(self::TYPE_FULL, null);
    }

    /**
     * @throws ScanRunException On unknown zones.
     */
    public static function zone(string $zone): self
    {
        if (!ScanZone::is_valid($zone)) {
            throw new ScanRunException('Unknown scan scope zone.');
        }

        return new self(self::TYPE_ZONE, $zone);
    }

    /**
     * @param array<array-key,mixed> $data
     *
     * @throws ScanRunException On malformed scope data.
     */
    public static function from_array(array $data): self
    {
        if (!array_key_exists('type', $data) || !is_string($data['type'])) {
            throw new ScanRunException('Malformed scan scope.');
        }

        if ($data['type'] === self::TYPE_FULL) {
            return self::full();
        }

        if ($data['type'] === self::TYPE_ZONE
            && array_key_exists('zone', $data)
            && is_string($data['zone'])) {
            return self::zone($data['zone']);
        }

        throw new ScanRunException('Malformed scan scope.');
    }

    /**
     * @return array<string,string>
     */
    public function to_array(): array
    {
        if ($this->type === self::TYPE_ZONE && is_string($this->zone)) {
            return ['type' => $this->type, 'zone' => $this->zone];
        }

        return ['type' => $this->type];
    }

    public function equals(ScanScope $other): bool
    {
        return $this->type === $other->type && $this->zone === $other->zone;
    }

    public function type(): string
    {
        return $this->type;
    }

    public function zone_name(): ?string
    {
        return $this->zone;
    }
}
