<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

/**
 * Execution-audit storage boundary (M4.3 safety).
 *
 * One narrow method: store a bounded audit record. Storage
 * failures fail loudly with a typed exception so the executor
 * can mark results degraded without confusing storage trouble
 * with mutation trouble.
 */
interface HardeningExecutionAuditRecorder
{
    /**
     * Store one execution audit record.
     *
     * @throws HardeningAuditException When the record cannot be stored.
     */
    public function record(HardeningExecutionAudit $audit): void;
}
