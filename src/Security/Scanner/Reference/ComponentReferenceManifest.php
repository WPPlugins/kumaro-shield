<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Reference;

use Kumaro\Shield\Security\Scanner\Component\ComponentIdentity;
use Kumaro\Shield\Security\Scanner\Component\ComponentProvenance;
use Kumaro\Shield\Security\Scanner\Integrity\IntegrityException;

/**
 * Validated authoritative component checksum manifest (M5.5).
 *
 * An immutable map of component-relative path → accepted digests
 * for exactly one component slug+version, served by the official
 * plugin checksum endpoint (DOCUMENTED in WP-CLI source, OBSERVED
 * live: `{plugin, version, source, zip, files: {path: {md5,
 * sha256}}}`, where either digest may be a single hex string or an
 * array of accepted hex strings — readme soft-edits after tagging
 * are published as multiple accepted digests).
 *
 * Validation is fail-closed: oversized collections, over-long
 * paths, non-hex digests, traversal/absolute/drive/UNC shapes,
 * backslashes, NUL bytes, non-file entries, digest-array bloat and
 * duplicate identities (including case-insensitive collisions,
 * which would hide files on Windows) reject the whole manifest.
 * The echoed `plugin`/`version` fields must equal the requested
 * identity — a reference for 1.2.3 never verifies 1.2.4, and a
 * manifest that does not name the requested slug binds nothing.
 *
 * Reference paths are identities only (REMOTE REFERENCE PATH !=
 * FILESYSTEM AUTHORITY): every hash operation re-resolves through
 * ComponentRoot plus the global ScanRoot with fresh containment.
 */
final class ComponentReferenceManifest
{
    /**
     * Live-observed ceiling: WooCommerce 11.1.0 serves 5862 files
     * in ~1.03 MiB. File bound matches the core manifest bound;
     * byte bound allows ~4x the largest observed component
     * response (dual digests plus source/zip strings per file).
     */
    public const MAX_FILES = 8192;

    public const MAX_RESPONSE_BYTES = 4194304;

    public const MAX_PATH_LENGTH = 512;

    /**
     * Readme soft-edits publish as digest arrays (OBSERVED: 2
     * entries). Eight accepted digests per algorithm is generous
     * headroom while keeping a hostile manifest's memory bounded.
     */
    public const MAX_DIGESTS_PER_FILE = 8;

    /**
     * @var ComponentIdentity
     */
    private $identity;

    /**
     * @var array<string,array{md5:string[],sha256:string[]}> Normalized path => accepted digests.
     */
    private $files;

    /**
     * @var int
     */
    private $fetched_at;

    /**
     * @param array<string,array{md5:string[],sha256:string[]}> $files Already validated + normalized.
     */
    private function __construct(ComponentIdentity $identity, array $files, int $fetched_at)
    {
        $this->identity   = $identity;
        $this->files      = $files;
        $this->fetched_at = $fetched_at;
    }

    /**
     * @param array<array-key,mixed> $decoded JSON-decoded response body.
     *
     * @throws IntegrityException On any schema or binding violation.
     */
    public static function from_response(array $decoded, ComponentIdentity $identity, int $fetched_at): self
    {
        if (!array_key_exists('plugin', $decoded) || $decoded['plugin'] !== $identity->slug()) {
            throw new IntegrityException('Component reference does not name the requested slug.');
        }

        if (!array_key_exists('version', $decoded) || $decoded['version'] !== $identity->version()) {
            throw new IntegrityException('Component reference does not name the requested version.');
        }

        if (!array_key_exists('files', $decoded) || !is_array($decoded['files'])) {
            throw new IntegrityException('Component reference has no file collection.');
        }

        $raw = $decoded['files'];

        if (count($raw) === 0 || count($raw) > self::MAX_FILES) {
            throw new IntegrityException('Component file collection size out of bounds.');
        }

        $files     = [];
        $seen_fold = [];

        foreach ($raw as $path => $entry) {
            if (!is_string($path)) {
                throw new IntegrityException('Component reference path must be a string.');
            }

            $normalized = self::normalize_reference_path($path);

            if ($normalized === null) {
                throw new IntegrityException('Invalid component reference path.');
            }

            $digests = self::normalize_entry($entry);

            if ($digests === null) {
                throw new IntegrityException('Invalid component reference digests.');
            }

            if (array_key_exists($normalized, $files)) {
                throw new IntegrityException('Duplicate component reference path.');
            }

            $folded = strtolower($normalized);

            if (array_key_exists($folded, $seen_fold)) {
                // Would hide one file behind another on
                // case-insensitive filesystems: fail closed.
                throw new IntegrityException('Case-colliding component reference path.');
            }

            $seen_fold[$folded]   = true;
            $files[$normalized] = $digests;
        }

        return new self($identity, $files, $fetched_at);
    }

    /**
     * Normalize one file entry to accepted digest lists, or null.
     * Either algorithm may be a single hex digest or an array of
     * accepted hex digests; at least one algorithm must be present
     * (mirrors WP-CLI sha256-first with md5 fallback: entries
     * without sha256 compare on md5 only, with the documented
     * weaker collision property for those entries).
     *
     * @param mixed $entry
     * @return array{md5:string[],sha256:string[]}|null
     */
    private static function normalize_entry($entry): ?array
    {
        if (!is_array($entry)) {
            return null;
        }

        $md5    = self::digest_list(isset($entry['md5']) ? $entry['md5'] : null, 32);
        $sha256 = self::digest_list(isset($entry['sha256']) ? $entry['sha256'] : null, 64);

        if ($md5 === null || $sha256 === null) {
            return null;
        }

        if ($md5 === [] && $sha256 === []) {
            return null;
        }

        return ['md5' => $md5, 'sha256' => $sha256];
    }

    /**
     * @param mixed $value
     * @return string[]|null Null on malformed, list otherwise.
     */
    private static function digest_list($value, int $hex_length): ?array
    {
        if ($value === null) {
            return [];
        }

        $candidates = is_array($value) ? array_values($value) : [$value];

        if ($candidates === [] || count($candidates) > self::MAX_DIGESTS_PER_FILE) {
            return null;
        }

        $pattern = $hex_length === 64 ? '/^[0-9a-f]{64}$/' : '/^[0-9a-f]{32}$/';
        $clean   = [];

        foreach ($candidates as $candidate) {
            if (!is_string($candidate) || preg_match($pattern, $candidate) !== 1) {
                return null;
            }

            $clean[] = $candidate;
        }

        return array_values(array_unique($clean));
    }

    /**
     * API slash-separated reference paths only: forward slashes,
     * no leading/trailing slashes, no dot segments, no backslashes,
     * no NUL, bounded length. Returns the normalized identity or
     * null when the path must not become reference authority.
     */
    public static function normalize_reference_path(string $path): ?string
    {
        if ($path === '' || strlen($path) > self::MAX_PATH_LENGTH || strpos($path, "\0") !== false) {
            return null;
        }

        if (strpos($path, '\\') !== false) {
            return null;
        }

        if ($path[0] === '/' || substr($path, -1) === '/') {
            return null;
        }

        if (strpos($path, '//') !== false) {
            return null;
        }

        if (preg_match('/^[A-Za-z]:/', $path) === 1) {
            return null;
        }

        $segments = explode('/', $path);

        foreach ($segments as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..') {
                return null;
            }
        }

        return implode('/', $segments);
    }

    public function identity(): ComponentIdentity
    {
        return $this->identity;
    }

    public function provenance(): string
    {
        return ComponentProvenance::WORDPRESS_ORG;
    }

    public function fetched_at(): int
    {
        return $this->fetched_at;
    }

    public function count(): int
    {
        return count($this->files);
    }

    public function has(string $relative): bool
    {
        return array_key_exists($relative, $this->files);
    }

    /**
     * @return array{md5:string[],sha256:string[]}|null
     */
    public function digests_for(string $relative): ?array
    {
        if (!array_key_exists($relative, $this->files)) {
            return null;
        }

        return $this->files[$relative];
    }

    /**
     * Whether this entry offers the stronger digest: sha256 is
     * compared first whenever the authority publishes it (WP-CLI
     * behavior, M5.1 dual-hash preference); md5 covers entries
     * that list no sha256.
     */
    public function prefers_sha256(string $relative): bool
    {
        return array_key_exists($relative, $this->files) && $this->files[$relative]['sha256'] !== [];
    }

    /**
     * @return string[]
     */
    public function paths(): array
    {
        return array_keys($this->files);
    }
}
