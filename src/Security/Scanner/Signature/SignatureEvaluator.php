<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Signature;

use Kumaro\Shield\Security\Scanner\Filesystem\FilesystemNode;
use Kumaro\Shield\Security\Scanner\Filesystem\FilesystemReader;
use Kumaro\Shield\Security\Scanner\Filesystem\ScanRoot;
use Kumaro\Shield\Security\Scanner\Inventory\FileInventoryEntry;

/**
 * Per-file signature evaluator (M5.7 foundation).
 *
 * One authorized file at a time, through five gates in a fixed
 * order: sensitive-path refusal (credentials are never opened),
 * extension eligibility, per-signature scope (files no signature
 * wants are never read), fresh authorization (resolve, re-type,
 * and re-contain — an inventory entry is metadata, never read
 * authority, so symlink/junction swaps and escapes die here with
 * zero bytes read), and finally bounded streaming match with
 * stability proof. Matches from unstable reads are discarded,
 * never published: evidence must describe bytes that still
 * represent the file.
 */
final class SignatureEvaluator
{
    /**
     * Hard per-file content cap: 4 MiB. Legitimate PHP sources
     * (WordPress core's largest are hundreds of KiB) finish far
     * below it; minified bundles and hostile padding hit an
     * honest TOO_LARGE instead of a full read. Streaming keeps
     * the 4 MiB case to 64 sequential 64 KiB chunks — trivial on
     * shared hosting.
     */
    public const DEFAULT_MAX_FILE_BYTES = 4194304;

    /**
     * @var SignatureRegistry
     */
    private $registry;

    /**
     * @var int
     */
    private $max_file_bytes;

    /**
     * @throws \InvalidArgumentException On non-positive budgets (caller bug).
     */
    public function __construct(SignatureRegistry $registry, int $max_file_bytes = self::DEFAULT_MAX_FILE_BYTES)
    {
        if ($max_file_bytes < 1) {
            throw new \InvalidArgumentException('Signature file budget must be positive.');
        }

        $this->registry       = $registry;
        $this->max_file_bytes = $max_file_bytes;
    }

    public function registry(): SignatureRegistry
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
    ): SignatureFileResult {
        $relative = $entry->relative();

        if ($relative === '' || strpos($relative, "\0") !== false) {
            return SignatureFileResult::skipped(SignatureFileResult::FAILED);
        }

        try {
            if (SignatureEligibility::is_sensitive($relative)) {
                return SignatureFileResult::skipped(SignatureFileResult::SKIPPED_SENSITIVE);
            }

            if (!SignatureEligibility::is_eligible($relative)) {
                return SignatureFileResult::skipped(SignatureFileResult::SKIPPED_NOT_ELIGIBLE);
            }

            $suffix = SignatureEligibility::dotted_suffix($relative);
            $scoped = [];

            foreach ($this->registry->signatures() as $signature) {
                if ($suffix !== '' && $signature->applies_to_extension($suffix)) {
                    $scoped[] = $signature;
                }
            }

            if ($scoped === []) {
                return SignatureFileResult::skipped(SignatureFileResult::SKIPPED_NOT_ELIGIBLE);
            }

            try {
                $absolute = $root->resolve_relative($relative)->absolute();
            } catch (\Exception $exception) {
                return SignatureFileResult::skipped(SignatureFileResult::UNSAFE_TARGET);
            }

            $node = $reader->read_node($absolute);

            if (!$node->is_ok()) {
                return SignatureFileResult::skipped(SignatureFileResult::UNREADABLE);
            }

            if ($node->is_link()) {
                // Indirection where a file was inventoried: refuse,
                // never follow, zero bytes read.
                return SignatureFileResult::skipped(SignatureFileResult::UNSAFE_TARGET);
            }

            if ($node->kind() !== FilesystemNode::KIND_FILE) {
                return SignatureFileResult::skipped(SignatureFileResult::UNSTABLE);
            }

            if (!$root->contains_effective_target($reader->canonicalize($absolute))) {
                return SignatureFileResult::skipped(SignatureFileResult::UNSAFE_TARGET);
            }

            return $this->stream_scan($entry, $absolute, $scoped, $content);
        } catch (\Throwable $exception) {
            return SignatureFileResult::skipped(SignatureFileResult::FAILED);
        }
    }

    /**
     * @param SignatureDefinition[] $scoped
     */
    private function stream_scan(
        FileInventoryEntry $entry,
        string $absolute,
        array $scoped,
        SignatureContentReader $content
    ): SignatureFileResult {
        try {
            $stream = $content->open($absolute, $this->max_file_bytes);
        } catch (\Throwable $exception) {
            return SignatureFileResult::skipped(SignatureFileResult::FAILED);
        }

        $matchers = [];

        foreach ($scoped as $index => $signature) {
            try {
                $matchers[$index] = new SignatureMatcher($signature->patterns());
            } catch (\Throwable $exception) {
                $stream->close();

                return SignatureFileResult::skipped(SignatureFileResult::FAILED);
            }
        }

        try {
            while (true) {
                $chunk = $stream->next_chunk();

                if ($chunk === null) {
                    break;
                }

                foreach ($matchers as $matcher) {
                    $matcher->feed($chunk);
                }
            }

            $status = $stream->status();
            $bytes  = $stream->bytes_read();
            $stream->close();
        } catch (\Throwable $exception) {
            $stream->close();

            return SignatureFileResult::skipped(SignatureFileResult::FAILED);
        }

        if ($status === ContentStream::TOO_LARGE) {
            return SignatureFileResult::create(SignatureFileResult::TOO_LARGE, [], $bytes);
        }

        if ($status === ContentStream::UNREADABLE || $status === ContentStream::DISAPPEARED) {
            return SignatureFileResult::create(SignatureFileResult::UNREADABLE, [], $bytes);
        }

        if ($status === ContentStream::UNSTABLE) {
            // Bytes moved under the read: any partial matches
            // describe bytes that no longer represent the file —
            // discard all of them.
            return SignatureFileResult::create(SignatureFileResult::UNSTABLE, [], $bytes);
        }

        if ($status !== ContentStream::END) {
            return SignatureFileResult::create(SignatureFileResult::FAILED, [], $bytes);
        }

        $observations = [];

        foreach ($scoped as $index => $signature) {
            $matches = $matchers[$index]->matches();

            if ($matches === []) {
                continue;
            }

            $offset = min($matches);

            try {
                $observations[] = SignatureObservation::create(
                    $entry->relative(),
                    $entry->zone(),
                    $signature->id(),
                    $signature->revision(),
                    $signature->category(),
                    $signature->severity(),
                    $signature->confidence(),
                    $offset,
                    $signature->provenance(),
                    $signature->title()
                );
            } catch (\Throwable $exception) {
                return SignatureFileResult::create(SignatureFileResult::FAILED, [], $bytes);
            }
        }

        if ($observations === []) {
            return SignatureFileResult::scanned($bytes);
        }

        return SignatureFileResult::matched($observations, $bytes);
    }
}
