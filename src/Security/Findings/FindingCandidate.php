<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

/**
 * Normalized finding candidate (M5.9 foundation).
 *
 * The ingestion port between scanner observations and durable
 * storage: each evidence-source adapter maps its observation
 * type into exactly one candidate, computing the deterministic
 * fingerprint from the source-specific identity parts. The
 * candidate carries no persistence concerns (no run IDs, no
 * timestamps, no occurrence counts) and no source contents —
 * only reviewable evidence detail inside bounded metadata.
 *
 * FINDING != FINAL_VERDICT: title and summary describe the
 * observed characteristic in plain bounded language and are
 * screened for verdict wording at construction, so a candidate
 * can never claim compromise, infection, or safety.
 */
final class FindingCandidate
{
    public const MAX_SOURCE_ID_LENGTH       = 128;
    public const MAX_PATH_LENGTH            = 1024;
    public const MAX_TITLE_LENGTH           = 512;
    public const MAX_SUMMARY_LENGTH         = 1024;
    public const MAX_EVIDENCE_VERSION_LEN   = 128;
    public const MAX_ZONE_LENGTH            = 32;

    /**
     * @var string[]
     */
    private static $verdict_fragments = [
        'confirmed',
        'definitely malicious',
        'is malware',
        'malware detected',
        'no malware',
        'infected',
        'compromised',
        'compromise',
        'infection',
        'backdoor',
        'webshell',
        'hacked',
        'malicious file',
        'is safe',
        'site is safe',
        'site is clean',
    ];

    /**
     * @var string
     */
    private $fingerprint;

    /**
     * @var string
     */
    private $source_type;

    /**
     * @var string
     */
    private $source_id;

    /**
     * @var string
     */
    private $relative_path;

    /**
     * @var string|null
     */
    private $zone;

    /**
     * @var string
     */
    private $severity;

    /**
     * @var string
     */
    private $confidence;

    /**
     * @var string
     */
    private $title;

    /**
     * @var string
     */
    private $summary;

    /**
     * @var FindingMetadata
     */
    private $metadata;

    /**
     * @var string
     */
    private $evidence_version;

    private function __construct()
    {
    }

    /**
     * @param string[] $fingerprint_parts Ordered string identity parts.
     * @param string|null $zone ScanZone value or null when the source carries none.
     * @throws \InvalidArgumentException On malformed candidates.
     */
    public static function create(
        array $fingerprint_parts,
        string $source_type,
        string $source_id,
        string $relative_path,
        ?string $zone,
        string $severity,
        string $confidence,
        string $title,
        string $summary,
        FindingMetadata $metadata,
        string $evidence_version
    ): self {
        FindingSourceType::assert_valid($source_type);

        if ($source_id === ''
            || strlen($source_id) > self::MAX_SOURCE_ID_LENGTH
            || strpos($source_id, "\0") !== false) {
            throw new \InvalidArgumentException('Finding source ID must be bounded and NUL-free.');
        }

        self::assert_relative_path($relative_path);

        if ($zone !== null
            && ($zone === ''
                || strlen($zone) > self::MAX_ZONE_LENGTH
                || strpos($zone, "\0") !== false)) {
            throw new \InvalidArgumentException('Finding zone must be a bounded string or null.');
        }

        if ($severity !== 'high' && $severity !== 'medium' && $severity !== 'low') {
            throw new \InvalidArgumentException('Invalid finding severity.');
        }

        if ($confidence !== 'high' && $confidence !== 'medium' && $confidence !== 'low') {
            throw new \InvalidArgumentException('Invalid finding confidence.');
        }

        foreach (['title' => $title, 'summary' => $summary] as $name => $value) {
            $limit = ($name === 'title') ? self::MAX_TITLE_LENGTH : self::MAX_SUMMARY_LENGTH;

            if ($value === '' || strlen($value) > $limit || strpos($value, "\0") !== false) {
                throw new \InvalidArgumentException('Finding ' . $name . ' must be bounded human wording.'); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            }

            foreach (self::$verdict_fragments as $fragment) {
                if (stripos($value, $fragment) !== false) {
                    throw new \InvalidArgumentException('Finding ' . $name . ' must not use verdict language.'); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                }
            }
        }

        if ($evidence_version === ''
            || strlen($evidence_version) > self::MAX_EVIDENCE_VERSION_LEN
            || strpos($evidence_version, "\0") !== false) {
            throw new \InvalidArgumentException('Finding evidence version must be bounded and NUL-free.');
        }

        $instance = new self();
        $instance->fingerprint      = FindingFingerprint::from_parts($fingerprint_parts);
        $instance->source_type      = $source_type;
        $instance->source_id        = $source_id;
        $instance->relative_path    = $relative_path;
        $instance->zone             = $zone;
        $instance->severity         = $severity;
        $instance->confidence       = $confidence;
        $instance->title            = $title;
        $instance->summary          = $summary;
        $instance->metadata         = $metadata;
        $instance->evidence_version = $evidence_version;

        return $instance;
    }

    /**
     * Normalized relative path only: never an absolute path, drive
     * letter, home directory, or external target. Rejects NUL,
     * backslashes (Windows separators leak host shape), drive
     * patterns, leading slashes, and parent traversal. Manual
     * byte checks only — no regex anywhere in this layer.
     *
     * @throws \InvalidArgumentException On non-relative paths.
     */
    public static function assert_relative_path(string $path): void
    {
        if ($path === ''
            || strlen($path) > self::MAX_PATH_LENGTH
            || strpos($path, "\0") !== false
            || strpos($path, '\\') !== false
            || $path[0] === '/'
            || ($path[0] === '.' && (strlen($path) === 1 || $path[1] === '/'))
            || strpos($path, '../') !== false
            || substr($path, -3) === '/..'
            || self::has_drive_prefix($path)) {
            throw new \InvalidArgumentException('Finding paths must be normalized relative paths.');
        }
    }

    private static function has_drive_prefix(string $path): bool
    {
        if (strlen($path) < 2 || $path[1] !== ':') {
            return false;
        }

        $first = ord($path[0]);

        return ($first >= 65 && $first <= 90) || ($first >= 97 && $first <= 122);
    }

    public function fingerprint(): string
    {
        return $this->fingerprint;
    }

    public function source_type(): string
    {
        return $this->source_type;
    }

    public function source_id(): string
    {
        return $this->source_id;
    }

    public function relative_path(): string
    {
        return $this->relative_path;
    }

    /**
     * @return string|null
     */
    public function zone()
    {
        return $this->zone;
    }

    public function severity(): string
    {
        return $this->severity;
    }

    public function confidence(): string
    {
        return $this->confidence;
    }

    public function title(): string
    {
        return $this->title;
    }

    public function summary(): string
    {
        return $this->summary;
    }

    public function metadata(): FindingMetadata
    {
        return $this->metadata;
    }

    public function evidence_version(): string
    {
        return $this->evidence_version;
    }
}
