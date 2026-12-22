<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Heuristic;

/**
 * Immutable deterministic heuristic definition (M5.8 foundation).
 *
 * One auditable unusual-characteristic family: a stable ID plus
 * integer revision, human rationale (title plus description —
 * what exact observable property triggers, why it is unusual,
 * and what legitimate cases may trigger it), category /
 * severity / confidence, builtin-only provenance, and a bounded
 * extension scope with explicit numeric parameters.
 *
 * Severity answers "potential impact if the associated behavior
 * were real and executable"; confidence answers "strength of
 * this observation as evidence FOR THE DESCRIBED
 * CHARACTERISTIC" — never byte-equality certainty and never a
 * claim about intent. The engine is syntax-blind (no parser, no
 * tokenizer): the same bytes occur in comments, string
 * literals, documentation, and test fixtures. Confidence
 * therefore discounts for that blindness — a syntax-blind
 * heuristic definition cannot carry HIGH confidence
 * (constructor-enforced), no matter how unusual the bytes
 * look. Neither scale claims the file is harmful.
 *
 * Titles and descriptions are programmatically screened for
 * verdict language at construction: a definition that calls its
 * signal confirmed, harmful, or otherwise decisive cannot exist
 * in this type, so wording discipline holds even as the
 * registry grows. Parameters are bounded data only (no
 * callbacks): window sizes, minimum run lengths, and proximity
 * distances that the streaming analyzer interprets.
 */
final class HeuristicDefinition
{
    public const SEVERITY_HIGH   = 'high';
    public const SEVERITY_MEDIUM = 'medium';
    public const SEVERITY_LOW    = 'low';

    public const CONFIDENCE_HIGH   = 'high';
    public const CONFIDENCE_MEDIUM = 'medium';
    public const CONFIDENCE_LOW    = 'low';

    public const MAX_ID_LENGTH        = 64;
    public const MAX_TEXT_LENGTH      = 1024;
    public const MAX_EXTENSION_COUNT  = 16;
    public const MAX_EXTENSION_LENGTH = 16;
    public const MAX_PARAM_COUNT      = 8;
    public const MAX_PARAM_KEY_LENGTH = 64;
    public const MAX_PARAM_TEXT_LENGTH = 256;
    public const MAX_PARAM_LIST_ITEMS  = 16;
    public const MAX_PARAM_LIST_ITEM_LENGTH = 64;
    public const MAX_PARAM_INT = 16777216;

    /**
     * Fragments that would turn rationale into a decisive claim.
     * Screened in titles and descriptions (case-insensitive
     * substring).
     *
     * @var string[]
     */
    private static $verdict_fragments = [
        'confirmed',
        'definitely malicious',
        'remove immediately',
        'site is hacked',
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
        'is compromised',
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
     * @var array<string,mixed> Bounded parameters.
     */
    private $parameters;

    /**
     * @var string[] Lowercase dotted extensions, e.g. `.php`.
     */
    private $applicable_extensions;

    /**
     * @param array<string,mixed> $parameters Already cleaned parameters.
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
        array $parameters,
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
        $this->parameters            = $parameters;
        $this->applicable_extensions = $applicable_extensions;
    }

    /**
     * @param array<array-key,mixed> $parameters Bounded threshold data.
     * @param array<array-key,mixed> $applicable_extensions Dotted lowercase suffixes.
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
        array $parameters,
        array $applicable_extensions
    ): self {
        if ($id === ''
            || strlen($id) > self::MAX_ID_LENGTH
            || strpos($id, "\0") !== false
            || !self::is_snake_id($id)) {
            throw new \InvalidArgumentException('Heuristic ID must be a bounded snake_case identifier.');
        }

        if ($revision < 1) {
            throw new \InvalidArgumentException('Heuristic revision must be positive.');
        }

        foreach (['title' => $title, 'description' => $description] as $name => $value) {
            if ($value === ''
                || strlen($value) > self::MAX_TEXT_LENGTH
                || strpos($value, "\0") !== false) {
                throw new \InvalidArgumentException('Heuristic ' . $name . ' must be bounded human rationale.'); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            }

            foreach (self::$verdict_fragments as $fragment) {
                if (stripos($value, $fragment) !== false) {
                    throw new \InvalidArgumentException(
                        'Heuristic ' . $name . ' must not use verdict language.' // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
                    );
                }
            }
        }

        HeuristicCategory::assert_valid($category);

        if ($severity !== self::SEVERITY_HIGH
            && $severity !== self::SEVERITY_MEDIUM
            && $severity !== self::SEVERITY_LOW) {
            throw new \InvalidArgumentException('Invalid heuristic severity.');
        }

        if ($confidence !== self::CONFIDENCE_HIGH
            && $confidence !== self::CONFIDENCE_MEDIUM
            && $confidence !== self::CONFIDENCE_LOW) {
            throw new \InvalidArgumentException('Invalid heuristic confidence.');
        }

        if ($provenance !== HeuristicProvenance::KUMARO_BUILTIN) {
            throw new \InvalidArgumentException('Only builtin provenance is admitted in v1.');
        }

        if ($confidence === self::CONFIDENCE_HIGH) {
            // SYNTAX_BLIND_HIGH_CONFIDENCE = PROHIBITED: the
            // streaming analyzer cannot tell executable code from
            // the same bytes inside comments, string literals,
            // documentation, or test fixtures, so a syntax-blind
            // heuristic must not claim high-strength evidence. A
            // future analyzer with proven context validation may
            // admit HIGH; this one never does.
            throw new \InvalidArgumentException('Syntax-blind heuristics cannot carry high confidence.');
        }

        $clean_parameters = self::clean_parameters($parameters);

        $clean_extensions = [];

        foreach (array_values($applicable_extensions) as $extension) {
            if (!is_string($extension) || !self::is_dotted_suffix($extension)) {
                throw new \InvalidArgumentException('Applicable extensions must be dotted lowercase suffixes.');
            }

            $clean_extensions[] = $extension;
        }

        if ($clean_extensions === [] || count($clean_extensions) > self::MAX_EXTENSION_COUNT) {
            throw new \InvalidArgumentException('Heuristic must scope 1-16 extensions.');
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
            $clean_parameters,
            $clean_extensions
        );
    }

    /**
     * @param array<array-key,mixed> $parameters
     * @return array<string,mixed>
     *
     * @throws \InvalidArgumentException On unbounded parameters.
     */
    private static function clean_parameters(array $parameters): array
    {
        if (count($parameters) > self::MAX_PARAM_COUNT) {
            throw new \InvalidArgumentException('Heuristic carries at most 8 parameters.');
        }

        $clean = [];

        foreach ($parameters as $key => $value) {
            if (!is_string($key)
                || $key === ''
                || strlen($key) > self::MAX_PARAM_KEY_LENGTH
                || strpos($key, "\0") !== false
                || !self::is_snake_id($key)) {
                throw new \InvalidArgumentException('Heuristic parameter keys must be bounded snake_case.');
            }

            if (is_int($value)) {
                if ($value < 0 || $value > self::MAX_PARAM_INT) {
                    throw new \InvalidArgumentException('Heuristic integer parameters must be bounded.');
                }

                $clean[$key] = $value;

                continue;
            }

            if (is_string($value)) {
                if ($value === ''
                    || strlen($value) > self::MAX_PARAM_TEXT_LENGTH
                    || strpos($value, "\0") !== false) {
                    throw new \InvalidArgumentException('Heuristic text parameters must be bounded.');
                }

                $clean[$key] = $value;

                continue;
            }

            if (is_array($value)) {
                $items = array_values($value);

                if ($items === [] || count($items) > self::MAX_PARAM_LIST_ITEMS) {
                    throw new \InvalidArgumentException('Heuristic list parameters must carry 1-16 items.');
                }

                $clean_items = [];

                foreach ($items as $item) {
                    if (!is_string($item)
                        || $item === ''
                        || strlen($item) > self::MAX_PARAM_LIST_ITEM_LENGTH
                        || strpos($item, "\0") !== false) {
                        throw new \InvalidArgumentException('Heuristic list items must be bounded strings.');
                    }

                    $clean_items[] = $item;
                }

                $clean[$key] = $clean_items;

                continue;
            }

            throw new \InvalidArgumentException('Heuristic parameters must be bounded ints, text, or string lists.');
        }

        return $clean;
    }

    /**
     * Manual snake_case check (no regex anywhere in the heuristic
     * engine — not even for static validation — so the
     * REGEX_HEURISTICS=DEFERRED claim is structurally provable).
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

    /**
     * @return array<string,mixed>
     */
    public function parameters(): array
    {
        return $this->parameters;
    }

    /**
     * @return string[]
     */
    public function applicable_extensions(): array
    {
        return $this->applicable_extensions;
    }

    /**
     * Whether this heuristic examines a file with the given final
     * suffix (already lowercased, with dot).
     */
    public function applies_to_extension(string $dotted_suffix): bool
    {
        return in_array($dotted_suffix, $this->applicable_extensions, true);
    }
}
