<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Integrity;

use Kumaro\Shield\Security\Scanner\Component\ComponentProvenance;
use Kumaro\Shield\Security\Scanner\Component\ComponentRoot;
use Kumaro\Shield\Security\Scanner\Filesystem\FilesystemNode;
use Kumaro\Shield\Security\Scanner\Filesystem\ScanRoot;
use Kumaro\Shield\Security\Scanner\Filesystem\FilesystemReader;
use Kumaro\Shield\Security\Scanner\Inventory\FileInventoryEntry;
use Kumaro\Shield\Security\Scanner\Reference\ComponentReferenceManifest;

/**
 * Per-entry component integrity evaluator (M5.5 foundation).
 *
 * Manifest-driven inside exactly one component scope: only
 * reference-covered paths are ever hashed (anything outside the
 * component prefix is silently not this component — sibling
 * plugins, core, uploads stay untouched); in-scope extras
 * classify without hashing. Every covered path is re-resolved
 * through the component scope, re-typed and re-contained against
 * BOTH the component root and the global scan root immediately
 * before hashing — a prior inventory entry never grants read
 * authority, because a file may have become a symlink, a junction
 * target, or an outside path since it was listed. A manifest must
 * never authorize reading another plugin, another theme, or core.
 *
 * Digests compare by set membership on the entry's algorithm
 * (sha256 first whenever published; published multi-digest
 * readme soft-edits accept any listed digest); mismatch is an
 * integrity fact, never a malware verdict. The single
 * CHECKSUM_MISMATCH construction below is the only one in
 * production: it runs exclusively on a complete observed digest
 * missing from the accepted set.
 *
 * Single-threaded call contract: each evaluate_entry() call resets
 * and then reports exact streamed bytes via last_bytes_read(), so
 * the accumulator charges byte budgets honestly without re-reading.
 */
final class ComponentIntegrityEvaluator
{
    /**
     * @var int
     */
    private $last_bytes_read = 0;

    /**
     * Evaluate one inventory entry against one component manifest.
     *
     * Returns null for paths outside this component's prefix
     * (another component's evidence, not this one's) and for
     * non-covered non-file entries (an extra directory surfaces
     * through its files; only manifest-covered paths interrogate
     * entry kinds).
     *
     * @param string $component_prefix ScanRoot-relative component
     *   scope: the directory prefix (`wp-content/plugins/akismet`)
     *   or the exact file path for single-file plugins.
     *
     * @throws \InvalidArgumentException On unusable budgets (caller bug).
     */
    public function evaluate_entry(
        FileInventoryEntry $entry,
        string $component_prefix,
        ComponentReferenceManifest $manifest,
        ComponentRoot $component_root,
        ComponentFileHasher $hasher,
        FilesystemReader $reader,
        ScanRoot $root,
        int $max_file_bytes
    ): ?ComponentIntegrityObservation {
        if ($max_file_bytes < 1) {
            throw new \InvalidArgumentException('Hash byte budget must be positive.');
        }

        $this->last_bytes_read = 0;

        $component_relative = self::component_relative_for($entry->relative(), $component_prefix, $root->flavor());

        if ($component_relative === null || $component_relative === '') {
            return null;
        }

        $provenance = ComponentProvenance::WORDPRESS_ORG;

        if (!$manifest->has($component_relative)) {
            if ($entry->type() !== FileInventoryEntry::TYPE_FILE) {
                return null;
            }

            // In-scope file with no reference entry: local
            // customization, generated artifact, or something
            // else entirely — integrity evidence, never malware.
            return ComponentIntegrityObservation::create(
                ComponentIntegrityObservation::EXTRA_COMPONENT_FILE,
                $component_relative,
                null,
                ComponentIntegrityObservation::empty_digests(),
                null,
                $provenance
            );
        }

        $digests = $manifest->digests_for($component_relative);

        if ($digests === null) {
            return $this->unstable($component_relative, $provenance);
        }

        $algorithm = $manifest->prefers_sha256($component_relative)
            ? ComponentHashResult::ALGORITHM_SHA256
            : ComponentHashResult::ALGORITHM_MD5;

        $absolute = $component_root->resolve_relative($component_relative);

        if ($absolute === null || !$root->contains_absolute($absolute)) {
            // Refused: digest comparison NOT PERFORMED. Explicit
            // anomaly, never a mismatch — and a scope that escapes
            // the authorized scan root is refused the same way.
            return ComponentIntegrityObservation::create(
                ComponentIntegrityObservation::UNSAFE_TARGET,
                $component_relative,
                $algorithm,
                $digests,
                null,
                $provenance
            );
        }

        $node = $reader->read_node($absolute);

        if (!$node->is_ok()) {
            if ($node->status() === FilesystemNode::STATUS_DISAPPEARED) {
                // Vanished between inventory and hash: a race, pinned
                // UNSTABLE and never auto-promoted to MISSING (which
                // would turn races into false missing claims).
                return $this->unstable($component_relative, $provenance);
            }

            return ComponentIntegrityObservation::create(
                ComponentIntegrityObservation::UNREADABLE_FILE,
                $component_relative,
                null,
                ComponentIntegrityObservation::empty_digests(),
                null,
                $provenance
            );
        }

        if ($node->is_link() || $node->kind() !== FilesystemNode::KIND_FILE) {
            // Expected a regular file, found otherwise. Proves the
            // file could not be verified — never that its bytes
            // differ, so never a checksum mismatch.
            return ComponentIntegrityObservation::create(
                ComponentIntegrityObservation::EXPECTED_COMPONENT_FILE_TYPE_CHANGED,
                $component_relative,
                $algorithm,
                $digests,
                null,
                $provenance
            );
        }

        $canonical = $reader->canonicalize($absolute);

        if (!$component_root->contains_absolute($canonical !== null ? $canonical : '')
            || !$root->contains_effective_target($canonical)) {
            // Deliberately refused to read across a component or
            // root boundary: digest comparison NOT PERFORMED.
            // Explicit anomaly, never a mismatch.
            return ComponentIntegrityObservation::create(
                ComponentIntegrityObservation::UNSAFE_TARGET,
                $component_relative,
                $algorithm,
                $digests,
                null,
                $provenance
            );
        }

        $hash = $hasher->hash_file($absolute, $max_file_bytes, $algorithm);

        $this->last_bytes_read = $hash->bytes_read();

        if ($hash->is_ok()) {
            $observed = $hash->digest();

            if (!is_string($observed)) {
                return $this->unstable($component_relative, $provenance);
            }

            if (in_array($observed, $digests[$algorithm], true)) {
                return ComponentIntegrityObservation::create(
                    ComponentIntegrityObservation::MATCHED,
                    $component_relative,
                    $algorithm,
                    $digests,
                    $observed,
                    $provenance
                );
            }

            return ComponentIntegrityObservation::create(
                ComponentIntegrityObservation::CHECKSUM_MISMATCH,
                $component_relative,
                $algorithm,
                $digests,
                $observed,
                $provenance
            );
        }

        if ($hash->status() === ComponentHashResult::TOO_LARGE) {
            return ComponentIntegrityObservation::create(
                ComponentIntegrityObservation::FILE_TOO_LARGE,
                $component_relative,
                null,
                ComponentIntegrityObservation::empty_digests(),
                null,
                $provenance
            );
        }

        if ($hash->status() === ComponentHashResult::UNSTABLE) {
            return $this->unstable($component_relative, $provenance);
        }

        if ($hash->status() === ComponentHashResult::DISAPPEARED) {
            // Gone between revalidation and open: same race caution
            // as vanished nodes — UNSTABLE, never MISSING.
            return $this->unstable($component_relative, $provenance);
        }

        if ($hash->status() === ComponentHashResult::HASH_FAILED) {
            return ComponentIntegrityObservation::create(
                ComponentIntegrityObservation::HASH_FAILED,
                $component_relative,
                null,
                ComponentIntegrityObservation::empty_digests(),
                null,
                $provenance
            );
        }

        return ComponentIntegrityObservation::create(
            ComponentIntegrityObservation::UNREADABLE_FILE,
            $component_relative,
            null,
            ComponentIntegrityObservation::empty_digests(),
            null,
            $provenance
        );
    }

    /**
     * Strip the component prefix to a manifest-relative path, or
     * null when the entry belongs to another scope. Pure and
     * segment-aware: `wp-content/plugins/foo-pro/x` is not inside
     * `wp-content/plugins/foo`. An entry equal to the prefix names
     * the single-file component itself (its basename is the single
     * allowed manifest identity).
     */
    public static function component_relative_for(string $relative, string $prefix, string $flavor): ?string
    {
        if ($prefix === '' || $relative === '') {
            return null;
        }

        if ($flavor === \Kumaro\Shield\Security\Scanner\Filesystem\PathNormalizer::FLAVOR_WINDOWS) {
            if (strtolower($relative) === strtolower($prefix)) {
                return self::basename_of($prefix);
            }

            if (strpos(strtolower($relative), strtolower($prefix) . '/') === 0) {
                return substr($relative, strlen($prefix) + 1);
            }

            return null;
        }

        if ($relative === $prefix) {
            return self::basename_of($prefix);
        }

        if (strpos($relative, $prefix . '/') === 0) {
            return substr($relative, strlen($prefix) + 1);
        }

        return null;
    }

    /**
     * @return string Basename of a relative path.
     */
    private static function basename_of(string $path): string
    {
        $position = strrpos($path, '/');

        if ($position === false) {
            return $path;
        }

        return substr($path, $position + 1);
    }

    public function last_bytes_read(): int
    {
        return $this->last_bytes_read;
    }

    private function unstable(string $component_relative, string $provenance): ComponentIntegrityObservation
    {
        return ComponentIntegrityObservation::create(
            ComponentIntegrityObservation::UNSTABLE_FILE,
            $component_relative,
            null,
            ComponentIntegrityObservation::empty_digests(),
            null,
            $provenance
        );
    }
}
