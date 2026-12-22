<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Integrity;

/**
 * Single-file content-hash port (M5.4 foundation).
 *
 * Hashes one already-authorized absolute path and nothing else: path
 * authority (M5.2 containment, fresh revalidation) belongs to the
 * caller — the evaluator — never to the hasher. Content reads exist
 * solely for digest calculation: no snippets, no parsing, no
 * execution, no storage of contents.
 */
interface FileHasher
{
    /**
     * Stream-hash one file, bounded by $max_bytes.
     *
     * @throws \InvalidArgumentException On unusable paths/budgets (caller bug).
     */
    public function hash_file(string $absolute_path, int $max_bytes): FileHashResult;
}
