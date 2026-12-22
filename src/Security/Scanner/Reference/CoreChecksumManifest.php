<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Reference;

use Kumaro\Shield\Security\Scanner\Integrity\IntegrityException;

/**
 * Validated authoritative checksum manifest (M5.4 foundation).
 *
 * An immutable, strictly validated map of relative path → MD5 for
 * exactly one WordPress version+locale. Validation is fail-closed:
 * oversized responses, over-long paths, non-hex digests, traversal,
 * absolute/drive/UNC shapes, backslashes, NUL bytes, non-file
 * entries and duplicate identities (including case-insensitive
 * collisions, which would hide files on Windows) all reject the
 * whole manifest — a compromised or confused source must never
 * yield a partially trusted reference.
 *
 * Reference paths are identities only (REMOTE CHECKSUM PATH !=
 * FILESYSTEM AUTHORITY): every hash operation re-resolves through
 * M5.2 path validation and fresh containment. Coverage is
 * manifest-driven — OBSERVED live behavior includes bundled
 * wp-content paths (default plugins/themes), so no content area is
 * excluded a priori; files outside the manifest are simply not
 * reference-covered.
 */
final class CoreChecksumManifest
{
    /**
     * Live-observed 7.1/en_US manifest: 3782 files, 327 KiB.
     * Bounds sit several multiples above that with room for years
     * of core growth, while stopping hostile responses cold.
     */
    public const MAX_FILES = 8192;

    public const MAX_RESPONSE_BYTES = 2097152;

    public const MAX_PATH_LENGTH = 512;

    public const PROVENANCE_WORDPRESS_ORG_LIVE = 'wordpress_org_live';

    /**
     * @var WordPressCoreIdentity
     */
    private $identity;

    /**
     * @var array<string,string> Normalized relative path => lowercase MD5.
     */
    private $checksums;

    /**
     * @var array<string,bool> Ancestor directory prefixes of manifest files.
     */
    private $directories;

    /**
     * @var string
     */
    private $provenance;

    /**
     * @var int
     */
    private $fetched_at;

    /**
     * @param array<string,string> $checksums Already validated + normalized.
     * @param array<string,bool>   $directories
     */
    private function __construct(
        WordPressCoreIdentity $identity,
        array $checksums,
        array $directories,
        string $provenance,
        int $fetched_at
    ) {
        $this->identity       = $identity;
        $this->checksums      = $checksums;
        $this->directories    = $directories;
        $this->provenance     = $provenance;
        $this->fetched_at     = $fetched_at;
    }

    /**
     * @param array<array-key,mixed> $decoded JSON-decoded response body.
     *
     * @throws IntegrityException On any schema violation.
     */
    public static function from_response(array $decoded, WordPressCoreIdentity $identity, int $fetched_at): self
    {
        if (!array_key_exists('checksums', $decoded) || !is_array($decoded['checksums'])) {
            throw new IntegrityException('Checksum response has no checksum collection.');
        }

        $raw = $decoded['checksums'];

        if (count($raw) === 0 || count($raw) > self::MAX_FILES) {
            throw new IntegrityException('Checksum collection size out of bounds.');
        }

        $checksums = [];
        $seen_fold = [];

        foreach ($raw as $path => $hash) {
            if (!is_string($path)) {
                throw new IntegrityException('Checksum path must be a string.');
            }

            $normalized = self::normalize_reference_path($path);

            if ($normalized === null) {
                throw new IntegrityException('Invalid checksum reference path.');
            }

            if (!is_string($hash) || preg_match('/^[0-9a-f]{32}$/', $hash) !== 1) {
                throw new IntegrityException('Invalid checksum digest (MD5 lowercase hex expected).');
            }

            if (array_key_exists($normalized, $checksums)) {
                throw new IntegrityException('Duplicate checksum reference path.');
            }

            $folded = strtolower($normalized);

            if (array_key_exists($folded, $seen_fold)) {
                // Would hide one file behind another on
                // case-insensitive filesystems: fail closed.
                throw new IntegrityException('Case-colliding checksum reference path.');
            }

            $seen_fold[$folded]     = true;
            $checksums[$normalized] = $hash;
        }

        $directories = [];

        foreach (array_keys($checksums) as $relative) {
            $position = strrpos($relative, '/');

            if ($position === false) {
                continue;
            }

            $directory = substr($relative, 0, $position);

            if ($directory !== '') {
                $directories[$directory] = true;
            }
        }

        return new self(
            $identity,
            $checksums,
            $directories,
            self::PROVENANCE_WORDPRESS_ORG_LIVE,
            $fetched_at
        );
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

    public function identity(): WordPressCoreIdentity
    {
        return $this->identity;
    }

    public function provenance(): string
    {
        return $this->provenance;
    }

    public function fetched_at(): int
    {
        return $this->fetched_at;
    }

    public function count(): int
    {
        return count($this->checksums);
    }

    public function has(string $relative): bool
    {
        return array_key_exists($relative, $this->checksums);
    }

    public function checksum_for(string $relative): ?string
    {
        if (!array_key_exists($relative, $this->checksums)) {
            return null;
        }

        return $this->checksums[$relative];
    }

    /**
     * @return string[]
     */
    public function paths(): array
    {
        return array_keys($this->checksums);
    }

    /**
     * Whether a non-manifest path sits in a reference-managed area:
     * a file whose parent directory exactly matches a manifest
     * file's parent directory. Root-level files are deliberately
     * NOT managed areas: every site legitimately owns root files
     * outside the manifest (wp-config.php, .htaccess, host files),
     * and flagging them would turn core integrity into a site-
     * specific alarm. Unknown PHP inside wp-admin/ or wp-includes/
     * keeps its extra observation; novel deeper subtrees stay silent
     * here — placement analysis (later milestone) owns them, and
     * root drops belong to it as well.
     */
    public function is_managed_area(string $relative): bool
    {
        if ($relative === '' || strpos($relative, "\0") !== false) {
            return false;
        }

        $position = strrpos($relative, '/');

        if ($position === false) {
            return false;
        }

        $directory = substr($relative, 0, $position);

        return array_key_exists($directory, $this->directories);
    }
}
