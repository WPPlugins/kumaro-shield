<?php

declare(strict_types=1);

namespace Kumaro\Shield\Environment;

/**
 * Read-only runtime environment boundary (M1.3 foundation).
 *
 * Exposes only narrowly required foundational facts so future
 * modules never scatter environment checks through their
 * implementation. No probing, no I/O, no writes — pure reads.
 */
interface Environment
{
    /**
     * Current PHP version (PHP_VERSION semantics), e.g. '8.2.29'.
     */
    public function php_version(): string;

    /**
     * Current WordPress version, or '' when undetectable.
     */
    public function wordpress_version(): string;

    public function is_multisite(): bool;

    public function is_ssl(): bool;

    /**
     * Whether the named PHP extension is loaded. The name is always
     * supplied explicitly by trusted code, never derived from input.
     */
    public function has_php_extension(string $extension): bool;
}
