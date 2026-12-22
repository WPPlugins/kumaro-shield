<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Signature;

/**
 * Fixed-byte multi-pattern stream matcher (M5.7 foundation).
 *
 * Feeds 64 KiB chunks and reports first-occurrence byte offsets
 * per pattern index. Cross-chunk occurrences are detected exactly
 * once via an overlap tail of (longest pattern − 1) bytes carried
 * between chunks: each search window is tail + new bytes, and an
 * occurrence is reported if and only if it is NOT fully contained
 * in the previous window (i.e. it ends past the new-bytes
 * boundary) — so boundary-spanning matches surface in the first
 * window that completes them, while tail-internal matches (seen
 * last round) stay silent. Duplicates within one window collapse
 * to the smallest offset; across windows the first report wins,
 * so one pattern yields at most one offset per file.
 *
 * Pure bytes throughout: `strpos` is binary-safe (NUL bytes,
 * invalid UTF-8, and megabyte single lines are ordinary input),
 * offsets are zero-based byte offsets, and no pattern language
 * exists — alternates are literal strings, matched literally.
 * Memory per matcher stays near one chunk plus the ≤255-byte
 * tail (longest v1 pattern is far shorter; the registry bound
 * caps the tail at 255 regardless).
 */
final class SignatureMatcher
{
    /**
     * @var string[] Literal alternates (non-empty, ≤255 bytes each).
     */
    private $patterns;

    /**
     * @var int Longest alternate length (≥1).
     */
    private $max_length;

    /**
     * @var string Carried overlap tail (≤ max_length − 1 bytes).
     */
    private $tail = '';

    /**
     * @var int File offset where the current window's new bytes start.
     */
    private $window_start = 0;

    /**
     * @var array<int,int|null> Pattern index => first reported offset.
     */
    private $first_offsets = [];

    /**
     * @param array<array-key,mixed> $patterns Candidate alternates (validated here).
     *
     * @throws \InvalidArgumentException On empty/oversized patterns (caller bug).
     */
    public function __construct(array $patterns)
    {
        $clean = [];

        foreach (array_values($patterns) as $pattern) {
            if (!is_string($pattern) || $pattern === '' || strlen($pattern) > 255) {
                throw new \InvalidArgumentException('Matcher patterns must be non-empty byte strings within bounds.');
            }

            $clean[] = $pattern;
        }

        if ($clean === []) {
            throw new \InvalidArgumentException('Matcher needs at least one pattern.');
        }

        $max = 0;

        foreach ($clean as $pattern) {
            $length = strlen($pattern);

            if ($length > $max) {
                $max = $length;
            }
        }

        $this->patterns   = $clean;
        $this->max_length = $max;

        foreach (array_keys($this->patterns) as $index) {
            $this->first_offsets[$index] = null;
        }
    }

    /**
     * Feed the next file chunk (file-absolute order, contiguous).
     *
     * @return array<int,int> Newly completed pattern index => zero-based byte offset.
     */
    public function feed(string $chunk): array
    {
        if ($chunk === '') {
            return [];
        }

        $window      = $this->tail . $chunk;
        $window_base = $this->window_start - strlen($this->tail);
        $chunk_start = $this->window_start;

        /** @var array<int,int> $found */
        $found = [];

        foreach ($this->patterns as $index => $pattern) {
            if ($this->first_offsets[$index] !== null) {
                continue;
            }

            $pattern_length = strlen($pattern);
            $search_from    = 0;

            while (true) {
                $position = strpos($window, $pattern, $search_from);

                if (!is_int($position)) {
                    break;
                }

                $start = $window_base + $position;
                $end   = $start + $pattern_length;

                if ($end > $chunk_start) {
                    // Not fully contained in the previous window:
                    // first window that completes it reports it.
                    $pattern_index = (int) $index;

                    $this->first_offsets[$pattern_index] = $start;
                    $found[$pattern_index]               = $start;

                    break;
                }

                $search_from = $position + 1;
            }
        }

        $keep = $this->max_length - 1;

        // substr() cannot fail here (non-empty window, in-range
        // negative length takes the whole tail) — proven by the
        // analyzer, kept branch-explicit for readers.
        $this->tail         = $keep > 0 ? substr($window, -$keep) : '';
        $this->window_start += strlen($chunk);

        return $found;
    }

    /**
     * @return array<int,int> Pattern index => first byte offset, for all matched patterns.
     */
    public function matches(): array
    {
        $matched = [];

        foreach ($this->first_offsets as $index => $offset) {
            if (is_int($offset)) {
                $matched[$index] = $offset;
            }
        }

        return $matched;
    }
}
