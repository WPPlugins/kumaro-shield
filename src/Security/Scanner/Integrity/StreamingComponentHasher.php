<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Integrity;

/**
 * Bounded streaming component hasher, md5 or sha256 (M5.5).
 *
 * The exact M5.4 streaming discipline, parameterized by algorithm
 * (M5.4's hasher stays frozen for core): 64 KiB chunks, never
 * whole-file slurps; stat-first per-file refusal so a hostile
 * multi-gigabyte file costs one stat; mid-stream growth past the
 * budget stops without a digest (partial hashes are never
 * compared); size/mtime drift across the stream discards the
 * digest as UNSTABLE instead of risking a false mismatch from an
 * active update. MD5 here is upstream-comparison compatibility
 * only; sha256 is compared first whenever the authority publishes
 * it (M5.1 dual-hash preference, WP-CLI behavior).
 */
final class StreamingComponentHasher implements ComponentFileHasher
{
    public const CHUNK_BYTES = 65536;

    public function hash_file(string $absolute_path, int $max_bytes, string $algorithm): ComponentHashResult
    {
        if ($absolute_path === '' || strpos($absolute_path, "\0") !== false) {
            throw new \InvalidArgumentException('Hash path must be non-empty and NUL-free.');
        }

        if ($max_bytes < 1) {
            throw new \InvalidArgumentException('Hash byte budget must be positive.');
        }

        if ($algorithm !== ComponentHashResult::ALGORITHM_MD5
            && $algorithm !== ComponentHashResult::ALGORITHM_SHA256) {
            throw new \InvalidArgumentException('Hash algorithm must be md5 or sha256.');
        }

        $size_before  = @filesize($absolute_path);
        $mtime_before = @filemtime($absolute_path);

        if (!is_int($size_before)) {
            if (@file_exists($absolute_path) !== true) {
                return ComponentHashResult::failure(ComponentHashResult::DISAPPEARED, $algorithm);
            }

            return ComponentHashResult::failure(ComponentHashResult::UNREADABLE, $algorithm);
        }

        if ($size_before > $max_bytes) {
            return ComponentHashResult::failure(ComponentHashResult::TOO_LARGE, $algorithm, 0, $size_before);
        }

        $handle = @fopen($absolute_path, 'rb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- WP_Filesystem cannot express bounded chunked hashing with pre/post stat guards and byte caps; read-only (rb) chunked read of an authorized absolute scan path.

        if (!is_resource($handle)) {
            if (@file_exists($absolute_path) !== true) {
                return ComponentHashResult::failure(ComponentHashResult::DISAPPEARED, $algorithm, 0, $size_before);
            }

            return ComponentHashResult::failure(ComponentHashResult::UNREADABLE, $algorithm, 0, $size_before);
        }

        $context    = hash_init($algorithm);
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

                return ComponentHashResult::failure(ComponentHashResult::TOO_LARGE, $algorithm, $bytes_read, $size_before);
            }

            hash_update($context, $chunk);
        }

        fclose($handle); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- WP_Filesystem cannot express bounded chunked hashing with pre/post stat guards and byte caps; read-only (rb) chunked read of an authorized absolute scan path.

        if ($failed) {
            return ComponentHashResult::failure(ComponentHashResult::HASH_FAILED, $algorithm, $bytes_read, $size_before);
        }

        $size_after  = @filesize($absolute_path);
        $mtime_after = @filemtime($absolute_path);

        if ($size_after !== $size_before) {
            // Size drifted — or stability became unprovable:
            // discard, do not compare.
            return ComponentHashResult::failure(ComponentHashResult::UNSTABLE, $algorithm, $bytes_read, $size_before);
        }

        if (is_int($mtime_before) && is_int($mtime_after) && $mtime_after !== $mtime_before) {
            return ComponentHashResult::failure(ComponentHashResult::UNSTABLE, $algorithm, $bytes_read, $size_before);
        }

        return ComponentHashResult::ok(hash_final($context), $algorithm, $bytes_read, $size_before);
    }
}
