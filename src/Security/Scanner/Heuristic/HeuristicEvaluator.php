<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Heuristic;

use Kumaro\Shield\Security\Scanner\Filesystem\FilesystemNode;
use Kumaro\Shield\Security\Scanner\Filesystem\FilesystemReader;
use Kumaro\Shield\Security\Scanner\Filesystem\ScanRoot;
use Kumaro\Shield\Security\Scanner\Inventory\FileInventoryEntry;
use Kumaro\Shield\Security\Scanner\Signature\ContentStream;
use Kumaro\Shield\Security\Scanner\Signature\SignatureContentReader;
use Kumaro\Shield\Security\Scanner\Signature\SignatureEligibility;

/**
 * Per-file heuristic evaluator (M5.8 foundation).
 *
 * One authorized file at a time, through five gates in a fixed
 * order: sensitive-path refusal (credentials are never opened),
 * extension eligibility (reused from the signature layer so the
 * two content engines never diverge), per-heuristic scope
 * (files no heuristic wants are never read), fresh
 * authorization (resolve, re-type, and re-contain — an
 * inventory entry is metadata, never read authority, so
 * symlink and junction swaps and escapes die here with zero
 * bytes read), and finally bounded streaming analysis with
 * stability proof. Signals from unstable reads are discarded,
 * never published: evidence must describe bytes that still
 * represent the file.
 *
 * Content arrives only through the shared authorized reader
 * port (the signature content reader and stream contracts are
 * reused directly — no second weaker filesystem reader, no raw
 * read calls anywhere in this layer). The streaming analyzer
 * interprets exactly the v1 characteristic families; the
 * registry supplies audit metadata for observations.
 */
final class HeuristicEvaluator
{
    /**
     * Hard per-file content cap: 4 MiB, identical to the
     * signature layer. Legitimate script sources finish far
     * below it; minified bundles and hostile padding hit an
     * honest TOO_LARGE instead of a full read. Streaming keeps
     * the 4 MiB case to 64 sequential 64 KiB chunks — trivial
     * on shared hosting.
     */
    public const DEFAULT_MAX_FILE_BYTES = 4194304;

    /**
     * @var HeuristicRegistry
     */
    private $registry;

    /**
     * @var int
     */
    private $max_file_bytes;

    /**
     * @throws \InvalidArgumentException On non-positive budgets (caller bug).
     */
    public function __construct(HeuristicRegistry $registry, int $max_file_bytes = self::DEFAULT_MAX_FILE_BYTES)
    {
        if ($max_file_bytes < 1) {
            throw new \InvalidArgumentException('Heuristic file budget must be positive.');
        }

        $this->registry       = $registry;
        $this->max_file_bytes = $max_file_bytes;
    }

    public function registry(): HeuristicRegistry
    {
        return $this->registry;
    }

    public function max_file_bytes(): int
    {
        return $this->max_file_bytes;
    }

    /**
     * Scan one inventory entry. Never throws on filesystem facts
     * (they become bounded statuses); caller bugs surface as
     * FAILED, never as silent skips.
     */
    public function scan_entry(
        FileInventoryEntry $entry,
        SignatureContentReader $content,
        FilesystemReader $reader,
        ScanRoot $root
    ): HeuristicFileResult {
        $relative = $entry->relative();

        if ($relative === '' || strpos($relative, "\0") !== false) {
            return HeuristicFileResult::skipped(HeuristicFileResult::FAILED);
        }

        try {
            if (SignatureEligibility::is_sensitive($relative)) {
                return HeuristicFileResult::skipped(HeuristicFileResult::SKIPPED_SENSITIVE);
            }

            if (!SignatureEligibility::is_eligible($relative)) {
                return HeuristicFileResult::skipped(HeuristicFileResult::SKIPPED_NOT_ELIGIBLE);
            }

            $suffix = SignatureEligibility::dotted_suffix($relative);
            $scoped = [];

            foreach ($this->registry->heuristics() as $heuristic) {
                if ($suffix !== '' && $heuristic->applies_to_extension($suffix)) {
                    $scoped[] = $heuristic;
                }
            }

            if ($scoped === []) {
                return HeuristicFileResult::skipped(HeuristicFileResult::SKIPPED_NOT_ELIGIBLE);
            }

            try {
                $absolute = $root->resolve_relative($relative)->absolute();
            } catch (\Exception $exception) {
                return HeuristicFileResult::skipped(HeuristicFileResult::UNSAFE_TARGET);
            }

            $node = $reader->read_node($absolute);

            if (!$node->is_ok()) {
                return HeuristicFileResult::skipped(HeuristicFileResult::UNREADABLE);
            }

            if ($node->is_link()) {
                // Indirection where a file was inventoried: refuse,
                // never follow, zero bytes read.
                return HeuristicFileResult::skipped(HeuristicFileResult::UNSAFE_TARGET);
            }

            if ($node->kind() !== FilesystemNode::KIND_FILE) {
                return HeuristicFileResult::skipped(HeuristicFileResult::UNSTABLE);
            }

            if (!$root->contains_effective_target($reader->canonicalize($absolute))) {
                return HeuristicFileResult::skipped(HeuristicFileResult::UNSAFE_TARGET);
            }

            return $this->stream_scan($entry, $absolute, $scoped, $content);
        } catch (\Throwable $exception) {
            return HeuristicFileResult::skipped(HeuristicFileResult::FAILED);
        }
    }

    /**
     * @param HeuristicDefinition[] $scoped
     */
    private function stream_scan(
        FileInventoryEntry $entry,
        string $absolute,
        array $scoped,
        SignatureContentReader $content
    ): HeuristicFileResult {
        try {
            $stream = $content->open($absolute, $this->max_file_bytes);
        } catch (\Throwable $exception) {
            return HeuristicFileResult::skipped(HeuristicFileResult::FAILED);
        }

        $analyzer = new HeuristicStreamAnalyzer();

        try {
            while (true) {
                $chunk = $stream->next_chunk();

                if ($chunk === null) {
                    break;
                }

                $analyzer->feed($chunk);
            }

            $status = $stream->status();
            $bytes  = $stream->bytes_read();
            $stream->close();
        } catch (\Throwable $exception) {
            $stream->close();

            return HeuristicFileResult::skipped(HeuristicFileResult::FAILED);
        }

        if ($status === ContentStream::TOO_LARGE) {
            return HeuristicFileResult::create(HeuristicFileResult::TOO_LARGE, [], $bytes);
        }

        if ($status === ContentStream::UNREADABLE || $status === ContentStream::DISAPPEARED) {
            return HeuristicFileResult::create(HeuristicFileResult::UNREADABLE, [], $bytes);
        }

        if ($status === ContentStream::UNSTABLE) {
            // Bytes moved under the read: any partial
            // characteristics describe bytes that no longer
            // represent the file — discard all of them.
            return HeuristicFileResult::create(HeuristicFileResult::UNSTABLE, [], $bytes);
        }

        if ($status !== ContentStream::END) {
            return HeuristicFileResult::create(HeuristicFileResult::FAILED, [], $bytes);
        }

        try {
            $analyzer->finish(true);
        } catch (\Throwable $exception) {
            return HeuristicFileResult::create(HeuristicFileResult::FAILED, [], $bytes);
        }

        $observations = [];

        foreach ($scoped as $heuristic) {
            $window = $this->window_for($heuristic->id(), $analyzer);

            if ($window === null) {
                continue;
            }

            try {
                $observations[] = HeuristicObservation::create(
                    $entry->relative(),
                    $entry->zone(),
                    $heuristic->id(),
                    $heuristic->revision(),
                    $heuristic->category(),
                    $heuristic->severity(),
                    $heuristic->confidence(),
                    $window['start'],
                    $window['length'],
                    $heuristic->provenance(),
                    $heuristic->title()
                );
            } catch (\Throwable $exception) {
                return HeuristicFileResult::create(HeuristicFileResult::FAILED, [], $bytes);
            }
        }

        if ($observations === []) {
            return HeuristicFileResult::scanned($bytes);
        }

        return HeuristicFileResult::matched($observations, $bytes);
    }

    /**
     * Map a heuristic ID to the analyzer window it measures. The
     * analyzer interprets exactly the v1 families; unknown IDs
     * yield no window (never a failure — the registry stays the
     * audit authority, the analyzer stays the measurement
     * authority).
     *
     * @return array{start:int,length:int}|null
     */
    private function window_for(string $heuristic_id, HeuristicStreamAnalyzer $analyzer): ?array
    {
        if ($heuristic_id === 'encoded_blob_near_dynamic_execution') {
            return $analyzer->h1_window();
        }

        if ($heuristic_id === 'layered_obfuscation_function_cluster') {
            return $analyzer->h2_window();
        }

        if ($heuristic_id === 'abnormally_long_encoded_literal') {
            return $analyzer->h3_window();
        }

        return null;
    }
}
