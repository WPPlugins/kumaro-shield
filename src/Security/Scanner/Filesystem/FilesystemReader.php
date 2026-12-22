<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Filesystem;

/**
 * Narrow read-only filesystem port (M5.2 foundation).
 *
 * Traversal policy lives in the walker, not here: this interface
 * exposes only the raw metadata operations the walker needs, so
 * domain code never calls PHP filesystem functions (or WordPress
 * APIs) directly and unit tests can substitute a deterministic fake.
 *
 * Deliberately content-free: there is no read-contents method, so a
 * metadata-only walker cannot escalate into content inspection by
 * accident. The walker receives absolute paths and returns
 * root-relative identities; adapters must never invent paths.
 */
interface FilesystemReader
{
    /**
     * List child basenames of an absolute directory path.
     */
    public function list_names(string $absolute_directory): DirectoryListing;

    /**
     * Probe one absolute path without following symlinks.
     */
    public function read_node(string $absolute_path): FilesystemNode;

    /**
     * Raw link target exactly as the filesystem reports it (relative
     * targets stay relative), or null when the path is not a link or
     * the target cannot be read. Never resolved, never followed.
     */
    public function read_link_target(string $absolute_link): ?string;

    /**
     * Canonical real path, or null when unresolvable (missing file,
     * loop, permission boundary). Used only for containment checks.
     */
    public function canonicalize(string $path): ?string;
}
