<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Placement;

use Kumaro\Shield\Security\Scanner\Filesystem\ScanZone;

/**
 * Immutable suspicious-placement observation (M5.6 foundation).
 *
 * Bounded metadata evidence that a file sits somewhere unusual
 * for its kind — never a verdict. Severity answers "how much
 * would this matter if abused"; confidence answers "how certain
 * is this placement match" (never a verdict question — that
 * question is out of scope and the scale must not be read
 * that way). No absolute paths, no contents, no snippets, no raw
 * outside targets: the relative path plus the rule identity is
 * the whole locator.
 */
final class PlacementObservation
{
    public const SEVERITY_HIGH   = 'high';
    public const SEVERITY_MEDIUM = 'medium';
    public const SEVERITY_LOW    = 'low';

    public const CONFIDENCE_HIGH   = 'high';
    public const CONFIDENCE_MEDIUM = 'medium';
    public const CONFIDENCE_LOW    = 'low';

    public const MAX_PATH_LENGTH     = 4096;
    public const MAX_TEXT_LENGTH     = 512;
    public const MAX_METADATA_ITEMS  = 16;
    public const MAX_METADATA_KEY    = 32;
    public const MAX_METADATA_STRING = 256;

    /**
     * @var string Root-relative path (bounded, NUL-free).
     */
    private $relative;

    /**
     * @var string ScanZone::*.
     */
    private $zone;

    /**
     * @var string Inventory file kind (v1: always ordinary files).
     */
    private $file_kind;

    /**
     * @var string Stable machine rule ID.
     */
    private $rule_id;

    /**
     * @var string SEVERITY_*.
     */
    private $severity;

    /**
     * @var string CONFIDENCE_*.
     */
    private $confidence;

    /**
     * @var string Bounded machine reason code.
     */
    private $reason_code;

    /**
     * @var string Administrator-facing title (review wording, never verdict).
     */
    private $title;

    /**
     * @var string Administrator-facing detail (review wording, never verdict).
     */
    private $detail;

    /**
     * @var array<string,string|int|null> Bounded evidence metadata.
     */
    private $metadata;

    /**
     * @param array<string,string|int|null> $metadata Already cleaned evidence metadata.
     */
    private function __construct(
        string $relative,
        string $zone,
        string $file_kind,
        string $rule_id,
        string $severity,
        string $confidence,
        string $reason_code,
        string $title,
        string $detail,
        array $metadata
    ) {
        $this->relative    = $relative;
        $this->zone        = $zone;
        $this->file_kind   = $file_kind;
        $this->rule_id     = $rule_id;
        $this->severity    = $severity;
        $this->confidence  = $confidence;
        $this->reason_code = $reason_code;
        $this->title       = $title;
        $this->detail      = $detail;
        $this->metadata    = $metadata;
    }

    /**
     * @param array<array-key,mixed> $metadata Evidence only: zone,
     *   extension, inventory size/mtime — never contents or hashes.
     *
     * @throws \InvalidArgumentException On malformed observations.
     */
    public static function create(
        string $relative,
        string $zone,
        string $file_kind,
        string $rule_id,
        string $severity,
        string $confidence,
        string $reason_code,
        string $title,
        string $detail,
        array $metadata = []
    ): self {
        if ($relative === ''
            || strlen($relative) > self::MAX_PATH_LENGTH
            || strpos($relative, "\0") !== false) {
            throw new \InvalidArgumentException('Observation path must be bounded and NUL-free.');
        }

        ScanZone::assert_valid($zone);

        if ($file_kind === '' || strpos($file_kind, "\0") !== false) {
            throw new \InvalidArgumentException('Observation file kind must be bounded.');
        }

        foreach (['rule_id' => $rule_id, 'reason_code' => $reason_code] as $name => $value) {
            if ($value === ''
                || strlen($value) > 64
                || strpos($value, "\0") !== false
                || preg_match('/^[a-z][a-z0-9_]{0,63}$/', $value) !== 1) {
                throw new \InvalidArgumentException('Observation ' . $name . ' must be a bounded snake_case ID.'); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            }
        }

        if ($severity !== self::SEVERITY_HIGH
            && $severity !== self::SEVERITY_MEDIUM
            && $severity !== self::SEVERITY_LOW) {
            throw new \InvalidArgumentException('Invalid observation severity.');
        }

        if ($confidence !== self::CONFIDENCE_HIGH
            && $confidence !== self::CONFIDENCE_MEDIUM
            && $confidence !== self::CONFIDENCE_LOW) {
            throw new \InvalidArgumentException('Invalid observation confidence.');
        }

        foreach (['title' => $title, 'detail' => $detail] as $name => $value) {
            if ($value === ''
                || strlen($value) > self::MAX_TEXT_LENGTH
                || strpos($value, "\0") !== false) {
                throw new \InvalidArgumentException('Observation ' . $name . ' must be bounded human wording.'); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            }
        }

        $clean_metadata = self::clean_metadata($metadata);

        if ($clean_metadata === null) {
            throw new \InvalidArgumentException('Observation metadata out of bounds.');
        }

        return new self(
            $relative,
            $zone,
            $file_kind,
            $rule_id,
            $severity,
            $confidence,
            $reason_code,
            $title,
            $detail,
            $clean_metadata
        );
    }

    /**
     * @param array<array-key,mixed> $metadata
     * @return array<string,string|int|null>|null
     */
    private static function clean_metadata(array $metadata): ?array
    {
        if (count($metadata) > self::MAX_METADATA_ITEMS) {
            return null;
        }

        $clean = [];

        foreach ($metadata as $key => $value) {
            if (!is_string($key)
                || $key === ''
                || strlen($key) > self::MAX_METADATA_KEY
                || strpos($key, "\0") !== false) {
                return null;
            }

            if (is_string($value)) {
                if (strlen($value) > self::MAX_METADATA_STRING || strpos($value, "\0") !== false) {
                    return null;
                }

                $clean[$key] = $value;
            } elseif (is_int($value) || $value === null) {
                $clean[$key] = $value;
            } else {
                return null;
            }
        }

        return $clean;
    }

    public function relative(): string
    {
        return $this->relative;
    }

    public function zone(): string
    {
        return $this->zone;
    }

    public function file_kind(): string
    {
        return $this->file_kind;
    }

    public function rule_id(): string
    {
        return $this->rule_id;
    }

    public function severity(): string
    {
        return $this->severity;
    }

    public function confidence(): string
    {
        return $this->confidence;
    }

    public function reason_code(): string
    {
        return $this->reason_code;
    }

    public function title(): string
    {
        return $this->title;
    }

    public function detail(): string
    {
        return $this->detail;
    }

    /**
     * @return array<string,string|int|null>
     */
    public function metadata(): array
    {
        return $this->metadata;
    }

    /**
     * Dedup identity: one file yields one observation per rule,
     * no matter how often the entry replays.
     */
    public function dedup_key(): string
    {
        return $this->relative . "\0" . $this->rule_id;
    }
}
