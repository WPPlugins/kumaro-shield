<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Integrity;

/**
 * Integrity-domain invariant violation (M5.4 foundation).
 *
 * Thrown for caller bugs (malformed identity, invalid manifest
 * shapes, unusable paths, missing WordPress HTTP). Operational
 * states (service down, bad identity, corrupt cache) travel as
 * bounded result codes, never as exceptions.
 */
final class IntegrityException extends \RuntimeException
{
}
