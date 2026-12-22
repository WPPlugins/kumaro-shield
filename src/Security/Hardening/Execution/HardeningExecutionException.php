<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

/**
 * Typed execution-adapter failure (M4.3 safety).
 *
 * Thrown by mutation adapters when capture, apply, or rollback
 * cannot complete. The executor translates it into FAILED,
 * ROLLED_BACK, ROLLBACK_FAILED, or a guarded refusal — it never
 * reaches administrators, audit context, or stored output.
 */
class HardeningExecutionException extends \RuntimeException
{
}
