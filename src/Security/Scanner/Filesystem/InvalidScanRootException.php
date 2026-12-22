<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Filesystem;

/**
 * Fatal scanner misconfiguration: the authorized root is unusable (M5.2).
 *
 * Thrown when a configured scan root is empty, relative, non-existent,
 * not a directory, or otherwise fails closed. Never used for ordinary
 * per-entry I/O failures — those become bounded inventory metadata.
 */
final class InvalidScanRootException extends \InvalidArgumentException
{
}
