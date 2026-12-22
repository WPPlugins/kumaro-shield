<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Integrity;

/**
 * Bounded streaming MD5 hasher (M5.4 foundation).
 *
 * Reads in 64 KiB chunks — never `file_get_contents()` on arbitrary
 * files — with three fail-closed rules: files over budget are
 * refused by stat before any byte is read (a 10 GB hostile file
 * costs one stat, never a comparison); mid-stream growth past the
 * budget stops without a digest (partial hashes are never
 * compared); size/mtime drift across the stream discards the digest
 * as UNSTABLE instead of risking a false mismatch from an active
 * update. MD5 here is upstream-comparison compatibility only, never
 * a claimed security primitive.
 */
final class StreamingFileHasher implements FileHasher
{
    public const CHUNK_BYTES = 65536;

    public function hash_file(string $absolute_path, int $max_bytes): FileHashResult
    {
        if ($absolute_path === '' || strpos($absolute_path, "\0") !== false) {
            throw new \InvalidArgumentException('Hash path must be non-empty and NUL-free.');
        }

        if ($max_bytes < 1) {
            throw new \InvalidArgumentException('Hash byte budget must be positive.');
        }

        $size_before  = @filesize($absolute_path);
        $mtime_before = @filemtime($absolute_path);

        if (!is_int($size_before)) {
            if (@file_exists($absolute_path) !== true) {
                return FileHashResult::failure(FileHashResult::DISAPPEARED);
            }

            return FileHashResult::failure(FileHashResult::UNREADABLE);
        }

        if ($size_before > $max_bytes) {
            return FileHashResult::failure(FileHashResult::TOO_LARGE, 0, $size_before);
        }

        $handle = @fopen($absolute_path, 'rb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- WP_Filesystem cannot express bounded chunked hashing with pre/post stat guards and byte caps; read-only (rb) chunked read of an authorized absolute scan path.

        if (!is_resource($handle)) {
            if (@file_exists($absolute_path) !== true) {
                return FileHashResult::failure(FileHashResult::DISAPPEARED, 0, $size_before);
            }

            return FileHashResult::failure(FileHashResult::UNREADABLE, 0, $size_before);
        }

        $context    = hash_init('md5');
        $bytes_read = 0;
        $failed     = false;

        while (!feof($handle)) {
            $chunk = fread($handle, self::CHUNK_BYTES); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- WP_Filesystem cannot express bounded chunked hashing with pre/post stat guards and byte caps; read-only (rb) chunked read of an authorized absolute scan path.

            if (!is_string($chunk)) {
                $failed = true;

                break;
            }

            if ($chunk === '') {
                break;
            }

            $bytes_read += strlen($chunk);

            if ($bytes_read > $max_bytes) {
                fclose($handle); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- WP_Filesystem cannot express bounded chunked hashing with pre/post stat guards and byte caps; read-only (rb) chunked read of an authorized absolute scan path.

                return FileHashResult::failure(FileHashResult::TOO_LARGE, $bytes_read, $size_before);
            }

            hash_update($context, $chunk);
        }

        fclose($handle); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- WP_Filesystem cannot express bounded chunked hashing with pre/post stat guards and byte caps; read-only (rb) chunked read of an authorized absolute scan path.

        if ($failed) {
            return FileHashResult::failure(FileHashResult::HASH_FAILED, $bytes_read, $size_before);
        }

        $size_after  = @filesize($absolute_path);
        $mtime_after = @filemtime($absolute_path);

        if ($size_after !== $size_before) {
            // Size drifted — or stability became unprovable:
            // discard, do not compare.
            return FileHashResult::failure(FileHashResult::UNSTABLE, $bytes_read, $size_before);
        }

        if (is_int($mtime_before) && is_int($mtime_after) && $mtime_after !== $mtime_before) {
            return FileHashResult::failure(FileHashResult::UNSTABLE, $bytes_read, $size_before);
        }

        return FileHashResult::ok(hash_final($context), $bytes_read, $size_before);
    }
}
