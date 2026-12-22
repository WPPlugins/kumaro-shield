<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Event\Persistence;

/**
 * Dedicated persistence/data-integrity exception (M2.2 foundation).
 *
 * Covers database failures, duplicate event identity, malformed
 * stored rows, encoding violations and storage-policy breaches.
 * Messages carry operation context (table, operation, constraint)
 * but never secret context payloads or full interpolated SQL.
 */
final class PersistenceException extends \RuntimeException
{
}
