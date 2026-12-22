<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Findings;

/**
 * Finding audit dispatch failure (M5.9 foundation).
 *
 * Audit is best-effort observability, never review truth: the
 * service catches this and degrades the audit flag instead of
 * rolling back a durable acknowledgement, reopening, or
 * resolution.
 */
final class FindingAuditException extends \RuntimeException
{
}
