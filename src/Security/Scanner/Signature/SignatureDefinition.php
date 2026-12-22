<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Signature;

/**
 * Immutable deterministic signature definition (M5.7 foundation).
 *
 * One auditable pattern family: a stable ID plus integer revision
 * (future updates supersede by revision, never by silent edit),
 * human rationale (title plus description — what behavior the
 * bytes represent and why legitimate code should not normally
 * match), category/severity/confidence, builtin-only provenance,
 * a fixed-byte match type, and 1–8 curated byte alternates with
 * an explicit extension scope.
 *
 * Severity answers "impact if this pattern were live malicious
 * code"; confidence answers "strength of this observation as
 * evidence FOR THE DESCRIBED BEHAVIOR" — never mere byte-equality
 * certainty (equality is already deterministic, so it cannot be
 * what the scale means). A context-blind fixed-byte match proves
 * a byte occurrence, not executable syntax: the same bytes occur
 * in comments, string literals, documentation, and signature
 * definitions themselves. Confidence therefore discounts for
 * that blindness — a fixed-byte definition cannot carry HIGH
 * confidence (constructor-enforced), no matter how suspicious
 * the bytes look. Neither scale claims compromise.
 *
 * Titles and descriptions are programmatically screened for
 * verdict language at construction: a definition that calls its
 * match confirmed, infected, or a backdoor cannot exist in this
 * type, so wording discipline holds even as the registry grows.
 */
final class SignatureDefinition
{
    public const SEVERITY_HIGH   = 'high';
    public const SEVERITY_MEDIUM = 'medium';
    public const SEVERITY_LOW    = 'low';

    public const CONFIDENCE_HIGH   = 'high';
    public const CONFIDENCE_MEDIUM = 'medium';
    public const CONFIDENCE_LOW    = 'low';

    public const MATCH_FIXED_BYTES = 'fixed_bytes';

    public const MAX_ID_LENGTH          = 64;
    /**
     * Rationale text ceiling: descriptions must carry behavior
     * rationale plus the context-blindness limitation
     * self-contained (each signature stays auditable alone), so
     * the ceiling fits paragraphs, not phrases. Findings still
     * reference signatures by ID, so per-finding cost is one ID
     * string regardless — this bound prices the static registry,
     * not the evidence stream.
     */
    public const MAX_TEXT_LENGTH        = 1024;
    public const MAX_PATTERNS           = 8;
    public const MAX_PATTERN_BYTES      = 256;
    public const MAX_EXTENSION_COUNT    = 16;
    public const MAX_EXTENSION_LENGTH   = 16;

    /**
     * Fragments that would turn rationale into verdict. Screened
     * in titles and descriptions (case-insensitive substring).
     *
     * @var string[]
     */
    private static $verdict_fragments = [
        'confirmed',
        'infected',
        'compromised',
        'backdoor',
        'definitely malicious',
        'remove immediately',
        'site is hacked',
    ];

    /**
     * @var string
     */
    private $id;

    /**
     * @var int
     */
    private $revision;

    /**
     * @var string
     */
    private $title;

    /**
     * @var string
     */
    private $description;

    /**
     * @var string
     */
    private $category;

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
    private $provenance;

    /**
     * @var string
     */
    private $match_type;

    /**
     * @var string[]
     */
    private $patterns;

    /**
     * @var string[] Lowercase dotted extensions, e.g. `.php`.
     */
    private $applicable_extensions;

    /**
     * @param string[] $patterns Already cleaned byte alternates.
     * @param string[] $applicable_extensions Already cleaned dotted suffixes.
     */
    private function __construct(
        string $id,
        int $revision,
        string $title,
        string $description,
        string $category,
        string $severity,
        string $confidence,
        string $provenance,
        string $match_type,
        array $patterns,
        array $applicable_extensions
    ) {
        $this->id                    = $id;
        $this->revision              = $revision;
        $this->title                 = $title;
        $this->description           = $description;
        $this->category              = $category;
        $this->severity              = $severity;
        $this->confidence            = $confidence;
        $this->provenance            = $provenance;
        $this->match_type            = $match_type;
        $this->patterns              = $patterns;
        $this->applicable_extensions = $applicable_extensions;
    }

    /**
     * @param array<array-key,mixed> $patterns Curated byte alternates (validated here).
     * @param array<array-key,mixed> $applicable_extensions Dotted lowercase suffixes (validated here).
     *
     * @throws \InvalidArgumentException On malformed definitions.
     */
    public static function create(
        string $id,
        int $revision,
        string $title,
        string $description,
        string $category,
        string $severity,
        string $confidence,
        string $provenance,
        string $match_type,
        array $patterns,
        array $applicable_extensions
    ): self {
        if ($id === ''
            || strlen($id) > self::MAX_ID_LENGTH
            || strpos($id, "\0") !== false
            || !self::is_snake_id($id)) {
            throw new \InvalidArgumentException('Signature ID must be a bounded snake_case identifier.');
        }

        if ($revision < 1) {
            throw new \InvalidArgumentException('Signature revision must be positive.');
        }

        foreach (['title' => $title, 'description' => $description] as $name => $value) {
            if ($value === ''
                || strlen($value) > self::MAX_TEXT_LENGTH
                || strpos($value, "\0") !== false) {
                throw new \InvalidArgumentException('Signature ' . $name . ' must be bounded human rationale.'); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            }

            foreach (self::$verdict_fragments as $fragment) {
                if (stripos($value, $fragment) !== false) {
                    throw new \InvalidArgumentException(
                        'Signature ' . $name . ' must not use verdict language.' // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    );
                }
            }
        }

        SignatureCategory::assert_valid($category);

        if ($severity !== self::SEVERITY_HIGH
            && $severity !== self::SEVERITY_MEDIUM
            && $severity !== self::SEVERITY_LOW) {
            throw new \InvalidArgumentException('Invalid signature severity.');
        }

        if ($confidence !== self::CONFIDENCE_HIGH
            && $confidence !== self::CONFIDENCE_MEDIUM
            && $confidence !== self::CONFIDENCE_LOW) {
            throw new \InvalidArgumentException('Invalid signature confidence.');
        }

        if ($provenance !== SignatureProvenance::KUMARO_BUILTIN) {
            throw new \InvalidArgumentException('Only builtin provenance is admitted in v1.');
        }

        if ($match_type !== self::MATCH_FIXED_BYTES) {
            throw new \InvalidArgumentException('Only fixed-byte matching is admitted in v1.');
        }

        if ($confidence === self::CONFIDENCE_HIGH) {
            // FIXED_BYTE_MATCH = BYTE_OCCURRENCE_EVIDENCE, never
            // executable-syntax proof: the matcher cannot tell code
            // from comments, strings, docs, or signature data, so a
            // context-blind fixed-byte definition must not claim
            // high-strength behavioral evidence. A future match
            // type with proven context validation may admit HIGH;
            // this one never does.
            throw new \InvalidArgumentException('Fixed-byte definitions cannot carry high confidence.');
        }

        $clean_patterns = [];

        foreach (array_values($patterns) as $pattern) {
            if (!is_string($pattern)
                || $pattern === ''
                || strlen($pattern) > self::MAX_PATTERN_BYTES) {
                throw new \InvalidArgumentException('Signature patterns must be bounded non-empty byte strings.');
            }

            $clean_patterns[] = $pattern;
        }

        if ($clean_patterns === [] || count($clean_patterns) > self::MAX_PATTERNS) {
            throw new \InvalidArgumentException('Signature must carry 1-8 curated patterns.');
        }

        if (count(array_unique($clean_patterns)) !== count($clean_patterns)) {
            throw new \InvalidArgumentException('Signature patterns must be distinct.');
        }

        $clean_extensions = [];

        foreach (array_values($applicable_extensions) as $extension) {
            if (!is_string($extension) || !self::is_dotted_suffix($extension)) {
                throw new \InvalidArgumentException('Applicable extensions must be dotted lowercase suffixes.');
            }

            $clean_extensions[] = $extension;
        }

        if ($clean_extensions === [] || count($clean_extensions) > self::MAX_EXTENSION_COUNT) {
            throw new \InvalidArgumentException('Signature must scope 1-16 extensions.');
        }

        $clean_extensions = array_values(array_unique($clean_extensions));

        return new self(
            $id,
            $revision,
            $title,
            $description,
            $category,
            $severity,
            $confidence,
            $provenance,
            $match_type,
            $clean_patterns,
            $clean_extensions
        );
    }

    /**
     * Manual snake_case check (no regex anywhere in the signature
     * engine — not even for static validation — so the
     * REGEX_SIGNATURES=DEFERRED claim is structurally provable).
     */
    private static function is_snake_id(string $value): bool
    {
        $length = strlen($value);

        if ($length < 1 || $length > self::MAX_ID_LENGTH) {
            return false;
        }

        for ($i = 0; $i < $length; $i++) {
            $byte = ord($value[$i]);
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

        return true;
    }

    /**
     * Manual dotted-suffix check (`.php`, `.phtml`): dot plus 1–15
     * lowercase alphanumerics, total within the extension bound.
     */
    private static function is_dotted_suffix(string $value): bool
    {
        $length = strlen($value);

        if ($length < 2 || $length > self::MAX_EXTENSION_LENGTH || $value[0] !== '.') {
            return false;
        }

        for ($i = 1; $i < $length; $i++) {
            $byte  = ord($value[$i]);
            $lower = ($byte >= 97 && $byte <= 122);
            $digit = ($byte >= 48 && $byte <= 57);

            if (!$lower && !$digit) {
                return false;
            }
        }

        return true;
    }

    public function id(): string
    {
        return $this->id;
    }

    public function revision(): int
    {
        return $this->revision;
    }

    public function title(): string
    {
        return $this->title;
    }

    public function description(): string
    {
        return $this->description;
    }

    public function category(): string
    {
        return $this->category;
    }

    public function severity(): string
    {
        return $this->severity;
    }

    public function confidence(): string
    {
        return $this->confidence;
    }

    public function provenance(): string
    {
        return $this->provenance;
    }

    public function match_type(): string
    {
        return $this->match_type;
    }

    /**
     * @return string[]
     */
    public function patterns(): array
    {
        return $this->patterns;
    }

    /**
     * Longest alternate length: drives the chunk-overlap window so
     * cross-boundary occurrences are never split.
     */
    public function max_pattern_length(): int
    {
        $max = 0;

        foreach ($this->patterns as $pattern) {
            $length = strlen($pattern);

            if ($length > $max) {
                $max = $length;
            }
        }

        return $max;
    }

    /**
     * @return string[]
     */
    public function applicable_extensions(): array
    {
        return $this->applicable_extensions;
    }

    /**
     * Whether this signature examines a file with the given final
     * suffix (already lowercased, with dot).
     */
    public function applies_to_extension(string $dotted_suffix): bool
    {
        return in_array($dotted_suffix, $this->applicable_extensions, true);
    }
}
