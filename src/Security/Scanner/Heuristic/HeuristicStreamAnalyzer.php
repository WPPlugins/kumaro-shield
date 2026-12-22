<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Heuristic;

/**
 * Streaming characteristic analyzer (M5.8 foundation).
 *
 * Consumes 64 KiB chunks in file order and latches at most one
 * window per v1 family. All features are streaming-compatible:
 * peak memory stays near one chunk plus a 4 KiB overlap tail,
 * no matter the file size, and CPU is linear with a small
 * constant (single pass over words plus single pass over bytes
 * per chunk).
 *
 * Three v1 families, all manual bounded byte work (no regex, no
 * tokenizer, no decode):
 *
 * - Encoded blob near dynamic execution: a contiguous
 *   base64-alphabet run of at least 512 bytes within 1024 bytes
 *   of a dynamic-execution primitive. Rationale for 1024: same
 *   region semantics (same block or neighboring lines) without
 *   file-wide pairing; a larger window would pair unrelated
 *   regions, a much smaller one would miss split loader shapes.
 * - Layered decoding cluster: the decode primitive plus one of
 *   the decompression or rotation primitives in one 1024 byte
 *   window. Requiring the decode member keeps legitimate HTTP
 *   decompression helpers quiet (they use the gz family alone).
 * - Long encoded-like run alone: a single 2048 byte run. The
 *   benign corpus peaks near 91 bytes, so 2048 is a greater
 *   than twentyfold margin; alone it stays weak evidence.
 *
 * Base64-like classifier: strict contiguous alphabet of
 * A-Z a-z 0-9 plus and slash, with up to two trailing padding
 * marks counted as part of the run. No alphabet-ratio math is
 * needed because the run is defined as fully conforming; no
 * decode is performed — representation only. Padding inside a
 * run restarts the run (assignment marks are not payload), so
 * ordinary assignments never merge into long runs.
 *
 * Identifier matcher: ASCII-only, case-insensitive (PHP call
 * names fold case), with identifier-boundary checks on both
 * sides and a bounded whitespace gap of at most 16 bytes before
 * the open mark. Lowercasing applies only to extracted words of
 * at most 32 bytes, never to whole content, so other features
 * are unaffected. Cross-chunk call shapes complete via the 4
 * KiB tail: a shape is reported if and only if it completes in
 * new bytes, so boundary-spanning shapes surface once and
 * tail-internal shapes stay silent. Words touching the window
 * end defer to the next window (at end of file they correctly
 * yield nothing, since no open mark can follow).
 *
 * Encoded runs use a byte state machine carried across chunks,
 * so runs of any length (even beyond one window) measure
 * exactly without buffering. Recent-event buffers prune to the
 * trailing 4 KiB, keeping memory bounded: at most a few hundred
 * call shapes and a handful of long runs can fit there.
 */
final class HeuristicStreamAnalyzer
{
    public const BLOB_MIN_H1      = 512;
    public const BLOB_MIN_H3      = 2048;
    public const PROXIMITY_BYTES  = 1024;
    public const TAIL_KEEP        = 4096;
    public const PRUNE_WINDOW     = 4096;
    public const MAX_IDENT_CHARS  = 32;
    public const MAX_WS_BETWEEN   = 16;

    /**
     * @var int Bytes consumed so far.
     */
    private $absolute_offset = 0;

    /**
     * @var string Carried overlap tail (at most TAIL_KEEP bytes).
     */
    private $tail = '';

    /**
     * @var array<int,array{start:int,end:int}> Recent execution shapes.
     */
    private $exec_recent = [];

    /**
     * @var array<int,array{start:int,end:int}> Recent decode shapes.
     */
    private $decode_recent = [];

    /**
     * @var array<int,array{start:int,end:int}> Recent second-primitive shapes.
     */
    private $secondary_recent = [];

    /**
     * @var array<int,array{start:int,length:int}> Recent long runs (>=512).
     */
    private $blob_recent = [];

    /**
     * @var array{start:int,length:int}|null
     */
    private $h1_window;

    /**
     * @var array{start:int,length:int}|null
     */
    private $h2_window;

    /**
     * @var array{start:int,length:int}|null
     */
    private $h3_window;

    /**
     * @var bool Whether a base64-like run is open across chunks.
     */
    private $in_run = false;

    /**
     * @var int Absolute start of the open run.
     */
    private $run_start = 0;

    /**
     * @var int Length of the open run so far.
     */
    private $run_length = 0;

    /**
     * @var int Trailing padding marks in the open run (0-2).
     */
    private $run_pad = 0;

    public function feed(string $chunk): void
    {
        if ($chunk === '') {
            return;
        }

        $window      = $this->tail . $chunk;
        $window_base = $this->absolute_offset - strlen($this->tail);
        $chunk_start = $this->absolute_offset;

        $this->scan_calls($window, $window_base, $chunk_start);
        $this->scan_bytes($chunk, $chunk_start);

        $new_offset = $chunk_start + strlen($chunk);

        $this->prune($new_offset);

        if (strlen($window) > self::TAIL_KEEP) {
            // substr() cannot fail here (non-empty window, in-range
            // negative length takes the whole tail) — proven by the
            // analyzer, kept branch-explicit for readers.
            $this->tail = substr($window, -self::TAIL_KEEP);
        } else {
            $this->tail = $window;
        }

        $this->absolute_offset = $new_offset;
    }

    /**
     * Flush a run open at end of file. Call once after the last
     * chunk when the stream ended cleanly; otherwise discard.
     */
    public function finish(bool $clean_end): void
    {
        if ($clean_end && $this->in_run) {
            $this->emit_run($this->run_start, $this->run_length);
            $this->in_run     = false;
            $this->run_length = 0;
            $this->run_pad    = 0;
        }
    }

    /**
     * @return array{start:int,length:int}|null
     */
    public function h1_window(): ?array
    {
        return $this->h1_window;
    }

    /**
     * @return array{start:int,length:int}|null
     */
    public function h2_window(): ?array
    {
        return $this->h2_window;
    }

    /**
     * @return array{start:int,length:int}|null
     */
    public function h3_window(): ?array
    {
        return $this->h3_window;
    }

    /**
     * Scan one tail-plus-chunk window for call shapes. Only shapes
     * completing in new bytes are recorded, so split shapes
     * report once and tail-internal shapes stay silent. Words
     * touching the window end defer (at end of file they yield
     * nothing, since no open mark can follow).
     */
    private function scan_calls(string $window, int $window_base, int $chunk_start): void
    {
        $n = strlen($window);
        $i = 0;

        while ($i < $n) {
            $byte = ord($window[$i]);
            $is_start = ($byte >= 65 && $byte <= 90)
                || ($byte >= 97 && $byte <= 122)
                || $byte === 95;

            if (!$is_start) {
                $i++;

                continue;
            }

            if ($i > 0 && self::is_ident_byte(ord($window[$i - 1]))) {
                $i++;

                continue;
            }

            $j = $i;

            while ($j < $n && ($j - $i) < self::MAX_IDENT_CHARS && self::is_ident_byte(ord($window[$j]))) {
                $j++;
            }

            if ($j >= $n) {
                // Word runs past the window edge: may continue in
                // the next chunk — defer.
                break;
            }

            $word_length = $j - $i;

            if ($word_length < 1 || $word_length > self::MAX_IDENT_CHARS) {
                $i = $j;

                continue;
            }

            $kind = self::classify_word($window, $i, $word_length);

            if ($kind === 0) {
                $i = $j;

                continue;
            }

            $k  = $j;
            $ws = 0;

            while ($k < $n
                && ($window[$k] === ' ' || $window[$k] === "\t" || $window[$k] === "\r" || $window[$k] === "\n")) {
                $k++;
                $ws++;

                if ($ws > self::MAX_WS_BETWEEN) {
                    break;
                }
            }

            if ($ws > self::MAX_WS_BETWEEN || $k >= $n) {
                // Gap runs past the window edge: the open mark may
                // arrive in the next chunk — defer.
                $i = $j;

                continue;
            }

            if ($window[$k] !== '(') {
                $i = $j;

                continue;
            }

            $abs_start = $window_base + $i;
            $abs_end   = $window_base + $k + 1;

            if ($abs_end > $chunk_start) {
                $this->record_call($kind, $abs_start, $abs_end);
            }

            $i = $j;
        }
    }

    /**
     * @param int $kind 1 = execution primitive, 2 = decode primitive, 3 = second primitive.
     */
    private function record_call(int $kind, int $abs_start, int $abs_end): void
    {
        if ($kind === 1) {
            $this->exec_recent[] = ['start' => $abs_start, 'end' => $abs_end];

            if ($this->h1_window === null) {
                foreach ($this->blob_recent as $blob) {
                    $start = $blob['start'];
                    $end   = $start + $blob['length'];

                    if ($abs_start >= $start - self::PROXIMITY_BYTES
                        && $abs_start <= $end + self::PROXIMITY_BYTES) {
                        $win_start = $start < $abs_start ? $start : $abs_start;
                        $win_end   = $end > $abs_end ? $end : $abs_end;

                        $this->h1_window = ['start' => $win_start, 'length' => $win_end - $win_start];

                        break;
                    }
                }
            }

            return;
        }

        if ($kind === 2) {
            $this->decode_recent[] = ['start' => $abs_start, 'end' => $abs_end];

            if ($this->h2_window === null) {
                foreach ($this->secondary_recent as $other) {
                    if (self::distance_within($abs_start, $other['start'], self::PROXIMITY_BYTES)) {
                        $win_start = $abs_start < $other['start'] ? $abs_start : $other['start'];
                        $win_end   = $abs_end > $other['end'] ? $abs_end : $other['end'];

                        $this->h2_window = ['start' => $win_start, 'length' => $win_end - $win_start];

                        break;
                    }
                }
            }

            return;
        }

        $this->secondary_recent[] = ['start' => $abs_start, 'end' => $abs_end];

        if ($this->h2_window === null) {
            foreach ($this->decode_recent as $other) {
                if (self::distance_within($abs_start, $other['start'], self::PROXIMITY_BYTES)) {
                    $win_start = $abs_start < $other['start'] ? $abs_start : $other['start'];
                    $win_end   = $abs_end > $other['end'] ? $abs_end : $other['end'];

                    $this->h2_window = ['start' => $win_start, 'length' => $win_end - $win_start];

                    break;
                }
            }
        }
    }

    /**
     * Per-byte run classifier over new chunk bytes only. The open
     * run state carries across chunks, so runs of any length
     * measure exactly with constant memory.
     */
    private function scan_bytes(string $chunk, int $chunk_start): void
    {
        $n = strlen($chunk);

        for ($index = 0; $index < $n; $index++) {
            $byte = ord($chunk[$index]);
            $abs  = $chunk_start + $index;

            if (self::is_b64_byte($byte)) {
                if ($this->run_pad > 0) {
                    // Payload mark after padding ends the prior run;
                    // this byte starts a fresh one.
                    $this->emit_run($this->run_start, $this->run_length);

                    $this->run_start  = $abs;
                    $this->run_length = 1;
                    $this->run_pad    = 0;
                    $this->in_run     = true;

                    continue;
                }

                if (!$this->in_run) {
                    $this->run_start  = $abs;
                    $this->run_length = 0;
                    $this->run_pad    = 0;
                    $this->in_run     = true;
                }

                $this->run_length++;

                continue;
            }

            if ($byte === 61 && $this->in_run && $this->run_pad < 2 && $this->run_length > 0) {
                $this->run_length++;
                $this->run_pad++;

                continue;
            }

            if ($this->in_run) {
                $this->emit_run($this->run_start, $this->run_length);

                $this->in_run     = false;
                $this->run_length = 0;
                $this->run_pad    = 0;
            }
        }
    }

    private function emit_run(int $start, int $length): void
    {
        if ($length < self::BLOB_MIN_H1) {
            return;
        }

        $this->blob_recent[] = ['start' => $start, 'length' => $length];

        if ($length >= self::BLOB_MIN_H3 && $this->h3_window === null) {
            $this->h3_window = ['start' => $start, 'length' => $length];
        }

        if ($this->h1_window === null) {
            $end = $start + $length;

            foreach ($this->exec_recent as $exec) {
                $position = $exec['start'];

                if ($position >= $start - self::PROXIMITY_BYTES
                    && $position <= $end + self::PROXIMITY_BYTES) {
                    $win_start = $start < $position ? $start : $position;
                    $win_end   = $end > $exec['end'] ? $end : $exec['end'];

                    $this->h1_window = ['start' => $win_start, 'length' => $win_end - $win_start];

                    break;
                }
            }
        }
    }

    private function prune(int $new_offset): void
    {
        $floor = $new_offset - self::PRUNE_WINDOW - 64;

        $exec = [];

        foreach ($this->exec_recent as $event) {
            if ($event['start'] >= $floor) {
                $exec[] = $event;
            }
        }

        $this->exec_recent = $exec;

        $decode = [];

        foreach ($this->decode_recent as $event) {
            if ($event['start'] >= $floor) {
                $decode[] = $event;
            }
        }

        $this->decode_recent = $decode;

        $secondary = [];

        foreach ($this->secondary_recent as $event) {
            if ($event['start'] >= $floor) {
                $secondary[] = $event;
            }
        }

        $this->secondary_recent = $secondary;

        $blobs = [];

        foreach ($this->blob_recent as $blob) {
            if ($blob['start'] + $blob['length'] >= $floor) {
                $blobs[] = $blob;
            }
        }

        $this->blob_recent = $blobs;
    }

    private static function distance_within(int $first, int $second, int $bound): bool
    {
        $delta = $first > $second ? $first - $second : $second - $first;

        return $delta <= $bound;
    }

    /**
     * Classify an identifier word in place (ASCII-only,
     * case-insensitive). Returns 1 for execution primitives, 2
     * for the decode primitive, 3 for second primitives, else 0.
     * Bare names only — call-shape punctuation is checked by the
     * caller, so definition lists without that punctuation stay
     * silent by construction.
     */
    private static function classify_word(string $window, int $offset, int $length): int
    {
        // Execution family.
        if ($length === 4 && self::word_equals($window, $offset, 'eval')) {
            return 1;
        }

        if ($length === 6 && self::word_equals($window, $offset, 'assert')) {
            return 1;
        }

        if ($length === 14 && self::word_equals($window, $offset, 'call_user_func')) {
            return 1;
        }

        if ($length === 15 && self::word_equals($window, $offset, 'create_function')) {
            return 1;
        }

        // Decode primitive.
        if ($length === 13 && self::word_equals($window, $offset, 'base64_decode')) {
            return 2;
        }

        // Second primitives.
        if ($length === 9 && self::word_equals($window, $offset, 'gzinflate')) {
            return 3;
        }

        if ($length === 12 && self::word_equals($window, $offset, 'gzuncompress')) {
            return 3;
        }

        if ($length === 8 && self::word_equals($window, $offset, 'gzdecode')) {
            return 3;
        }

        if ($length === 9 && self::word_equals($window, $offset, 'str_rot13')) {
            return 3;
        }

        return 0;
    }

    private static function word_equals(string $window, int $offset, string $needle): bool
    {
        $length = strlen($needle);

        for ($i = 0; $i < $length; $i++) {
            $byte   = ord($window[$offset + $i]);
            $lower  = ($byte >= 65 && $byte <= 90) ? $byte + 32 : $byte;
            $wanted = ord($needle[$i]);

            if ($lower !== $wanted) {
                return false;
            }
        }

        return true;
    }

    private static function is_ident_byte(int $byte): bool
    {
        return ($byte >= 48 && $byte <= 57)
            || ($byte >= 65 && $byte <= 90)
            || ($byte >= 97 && $byte <= 122)
            || $byte === 95;
    }

    private static function is_b64_byte(int $byte): bool
    {
        return ($byte >= 48 && $byte <= 57)
            || ($byte >= 65 && $byte <= 90)
            || ($byte >= 97 && $byte <= 122)
            || $byte === 43
            || $byte === 47;
    }
}
