<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Filesystem;

/**
 * Refused path construction: input that could escape the root (M5.2).
 *
 * Thrown for NUL bytes, absolute-path injection, drive/UNC switching,
 * and any `..` traversal in caller-supplied relative paths. Fail-closed
 * by construction: unsafe values cannot flow deeper into scanner code.
 */
final class PathEscapeException extends \RuntimeException
{
}
