<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

/**
 * Typed audit-storage failure (M4.3 safety).
 *
 * Thrown by audit recorders when an execution audit cannot be
 * stored. The executor marks the result as audit-degraded
 * instead of failing the remediation — a stored security change
 * is never rolled back merely because logging failed, and the
 * degradation stays visible on the result.
 */
class HardeningAuditException extends \RuntimeException
{
}
