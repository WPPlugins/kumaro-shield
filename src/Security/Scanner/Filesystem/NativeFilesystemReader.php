<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Filesystem;

/**
 * Default read-only PHP filesystem adapter (M5.2 foundation).
 *
 * Direct local metadata calls only (`is_link`, `is_dir`, `is_file`,
 * `is_readable`, `filesize`, `filemtime`, `scandir`, `readlink`,
 * `realpath`). No shell, no WP-CLI, no `WP_Filesystem` credential
 * prompts: ordinary local read enumeration must not interrupt an
 * administrator for credentials (M5.1 §22).
 *
 * Read-only by construction: this class contains no content readers
 * (`file_get_contents`, `fopen`, `readfile`, hashing) and no mutation
 * calls. Native warnings on attacker-controlled/broken paths are
 * contained with narrow `@` suppression on the single fallible call
 * (never a global handler), and every failure surfaces as a typed
 * node/listing status the walker can classify.
 */
final class NativeFilesystemReader implements FilesystemReader
{
    public function list_names(string $absolute_directory): DirectoryListing
    {
        $names = @scandir($absolute_directory);

        if (is_array($names)) {
            return DirectoryListing::ok($names);
        }

        if (@file_exists($absolute_directory) !== true) {
            return DirectoryListing::error(DirectoryListing::STATUS_DISAPPEARED);
        }

        return DirectoryListing::error(DirectoryListing::STATUS_UNREADABLE);
    }

    public function read_node(string $absolute_path): FilesystemNode
    {
        // Links first: is_dir/is_file follow links, so checking them
        // before is_link would silently inspect link targets.
        if (@is_link($absolute_path) === true) {
            return FilesystemNode::symlink($absolute_path, @is_readable($absolute_path) === true);
        }

        if (@file_exists($absolute_path) !== true) {
            return FilesystemNode::error($absolute_path, FilesystemNode::STATUS_DISAPPEARED);
        }

        $readable = @is_readable($absolute_path) === true;
        $mtime    = @filemtime($absolute_path);

        if (@is_dir($absolute_path) === true) {
            return FilesystemNode::directory(
                $absolute_path,
                $readable,
                is_int($mtime) ? $mtime : null
            );
        }

        if (@is_file($absolute_path) === true) {
            $size = @filesize($absolute_path);

            if (!$readable) {
                return FilesystemNode::error($absolute_path, FilesystemNode::STATUS_UNREADABLE);
            }

            return FilesystemNode::file(
                $absolute_path,
                true,
                is_int($size) ? $size : null,
                is_int($mtime) ? $mtime : null
            );
        }

        if (!$readable) {
            return FilesystemNode::error($absolute_path, FilesystemNode::STATUS_UNREADABLE);
        }

        // Exists and is readable, but is neither dir nor file
        // (socket, fifo, device…): inventoried as OTHER, never opened.
        return FilesystemNode::other($absolute_path, $readable);
    }

    public function read_link_target(string $absolute_link): ?string
    {
        $target = @readlink($absolute_link);

        if (!is_string($target)) {
            return null;
        }

        if (strpos($target, "\0") !== false) {
            return null;
        }

        return $target;
    }

    public function canonicalize(string $path): ?string
    {
        if (strpos($path, "\0") !== false) {
            return null;
        }

        $real = @realpath($path);

        if (!is_string($real)) {
            return null;
        }

        return $real;
    }
}
