<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Integrity;

use Kumaro\Shield\Security\Scanner\Filesystem\FilesystemNode;
use Kumaro\Shield\Security\Scanner\Filesystem\FilesystemPath;
use Kumaro\Shield\Security\Scanner\Filesystem\FilesystemReader;
use Kumaro\Shield\Security\Scanner\Filesystem\PathEscapeException;
use Kumaro\Shield\Security\Scanner\Filesystem\ScanRoot;
use Kumaro\Shield\Security\Scanner\Inventory\FileInventoryEntry;
use Kumaro\Shield\Security\Scanner\Reference\CoreChecksumManifest;

/**
 * Per-entry core integrity evaluator (M5.4 foundation).
 *
 * Manifest-driven: only reference-covered paths are ever hashed
 * (non-manifest uploads/plugins/themes stay untouched — plugin and
 * theme integrity belong to M5.5); extras in reference-managed areas
 * are classified without hashing. Every covered path is
 * re-resolved, re-typed and re-contained immediately before hashing
 * — a prior inventory entry never grants read authority, because a
 * file may have become a symlink, junction target or outside path
 * since it was listed. Digests compare with hash_equals; mismatch
 * is an integrity fact, never a malware verdict.
 *
 * Single-threaded call contract: each evaluate_entry() call resets
 * and then reports exact streamed bytes via last_bytes_read(), so
 * the accumulator charges byte budgets honestly without re-reading.
 */
final class CoreIntegrityEvaluator
{
    /**
     * @var int
     */
    private $last_bytes_read = 0;
    /**
     * Evaluate one inventory entry against the manifest.
     *
     * Returns null for paths outside reference ownership (silent
     * skip — M5.5 territory, not core evidence) and for non-covered
     * non-file entries (an extra directory surfaces through its
     * files; only manifest-covered paths interrogate entry kinds).
     *
     * The single CHECKSUM_MISMATCH construction below is the only
     * one in production: it runs exclusively on two complete
     * digests that differ (pinned by structural test).
     *
     * @throws \InvalidArgumentException On unusable budgets (caller bug).
     */
    public function evaluate_entry(
        FileInventoryEntry $entry,
        CoreChecksumManifest $manifest,
        FileHasher $hasher,
        FilesystemReader $reader,
        ScanRoot $root,
        int $max_file_bytes
    ): ?CoreIntegrityObservation {
        if ($max_file_bytes < 1) {
            throw new \InvalidArgumentException('Hash byte budget must be positive.');
        }

        $this->last_bytes_read = 0;

        $relative = $entry->relative();

        if (!$manifest->has($relative)) {
            if ($entry->type() !== FileInventoryEntry::TYPE_FILE || !$manifest->is_managed_area($relative)) {
                return null;
            }

            return CoreIntegrityObservation::create(
                CoreIntegrityObservation::EXTRA_IN_CORE_MANAGED_AREA,
                $relative,
                null,
                null,
                $manifest->provenance()
            );
        }

        $expected = $manifest->checksum_for($relative);

        if (!is_string($expected)) {
            return CoreIntegrityObservation::create(
                CoreIntegrityObservation::UNSTABLE_FILE,
                $relative,
                null,
                null,
                $manifest->provenance()
            );
        }

        try {
            $absolute = $root->resolve_relative($relative)->absolute();
        } catch (PathEscapeException $exception) {
            return $this->unstable($manifest, $relative);
        } catch (\InvalidArgumentException $exception) {
            return $this->unstable($manifest, $relative);
        }

        $node = $reader->read_node($absolute);

        if (!$node->is_ok()) {
            if ($node->status() === FilesystemNode::STATUS_DISAPPEARED) {
                // Vanished between inventory and hash: a race, pinned
                // UNSTABLE and never auto-promoted to MISSING (which
                // would turn races into false missing claims).
                return $this->unstable($manifest, $relative);
            }

            return CoreIntegrityObservation::create(
                CoreIntegrityObservation::UNREADABLE_FILE,
                $relative,
                null,
                null,
                $manifest->provenance()
            );
        }

        if ($node->is_link() || $node->kind() !== FilesystemNode::KIND_FILE) {
            // Expected a regular file, found otherwise. Proves the
            // file could not be verified — never that its bytes
            // differ, so never a checksum mismatch.
            return CoreIntegrityObservation::create(
                CoreIntegrityObservation::EXPECTED_FILE_TYPE_CHANGED,
                $relative,
                $expected,
                null,
                $manifest->provenance()
            );
        }

        if (!$root->contains_effective_target($reader->canonicalize($absolute))) {
            // Deliberately refused to read: digest comparison NOT
            // PERFORMED. Explicit anomaly, never a mismatch.
            return CoreIntegrityObservation::create(
                CoreIntegrityObservation::UNSAFE_TARGET,
                $relative,
                $expected,
                null,
                $manifest->provenance()
            );
        }

        $hash = $hasher->hash_file($absolute, $max_file_bytes);

        $this->last_bytes_read = $hash->bytes_read();

        if ($hash->is_ok()) {
            $observed = $hash->digest();

            if (!is_string($observed)) {
                return $this->unstable($manifest, $relative);
            }

            if (hash_equals($expected, $observed)) {
                return CoreIntegrityObservation::create(
                    CoreIntegrityObservation::MATCHED,
                    $relative,
                    $expected,
                    $observed,
                    $manifest->provenance()
                );
            }

            return CoreIntegrityObservation::create(
                CoreIntegrityObservation::CHECKSUM_MISMATCH,
                $relative,
                $expected,
                $observed,
                $manifest->provenance()
            );
        }

        if ($hash->status() === FileHashResult::TOO_LARGE) {
            return CoreIntegrityObservation::create(
                CoreIntegrityObservation::FILE_TOO_LARGE,
                $relative,
                null,
                null,
                $manifest->provenance()
            );
        }

        if ($hash->status() === FileHashResult::UNSTABLE) {
            return $this->unstable($manifest, $relative);
        }

        if ($hash->status() === FileHashResult::DISAPPEARED) {
            // Gone between revalidation and open: same race caution
            // as vanished nodes — UNSTABLE, never MISSING.
            return $this->unstable($manifest, $relative);
        }

        if ($hash->status() === FileHashResult::HASH_FAILED) {
            return CoreIntegrityObservation::create(
                CoreIntegrityObservation::HASH_FAILED,
                $relative,
                null,
                null,
                $manifest->provenance()
            );
        }

        return CoreIntegrityObservation::create(
            CoreIntegrityObservation::UNREADABLE_FILE,
            $relative,
            null,
            null,
            $manifest->provenance()
        );
    }

    public function last_bytes_read(): int
    {
        return $this->last_bytes_read;
    }

    private function unstable(CoreChecksumManifest $manifest, string $relative): CoreIntegrityObservation
    {
        return CoreIntegrityObservation::create(
            CoreIntegrityObservation::UNSTABLE_FILE,
            $relative,
            null,
            null,
            $manifest->provenance()
        );
    }
}
