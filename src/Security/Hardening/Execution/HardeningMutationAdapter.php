<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

/**
 * Narrow per-control mutation boundary (M4.3 safety).
 *
 * One explicitly approved control per implementation, with
 * narrowly named methods for exactly one bounded change: read
 * the current state, perform the single mutation, restore the
 * captured state. No generic option writer, no file writer, no
 * SQL, no shell, no dynamic function names, no reflection, no
 * callbacks — a structural test pins this interface down, and
 * an allowlist test proves mutation calls exist only inside
 * explicitly approved adapter files (of which production
 * currently ships zero).
 */
interface HardeningMutationAdapter
{
    /**
     * Identifier of the single control this adapter may mutate.
     */
    public function control_id(): string;

    /**
     * Read the exact bounded state needed to restore this
     * control later. Read-only; captures nothing unrelated.
     *
     * @throws HardeningExecutionException When the state cannot be captured safely.
     */
    public function capture_before_state(): HardeningBeforeState;

    /**
     * Perform the one bounded mutation for this control, moving
     * it toward the server-side desired state given at
     * construction. Exactly one target, no parameters.
     *
     * @throws HardeningExecutionException When the change cannot be performed safely.
     */
    public function apply(): void;

    /**
     * Restore exactly the captured state for this control —
     * nothing more. Exactly one bounded attempt per call.
     *
     * @throws HardeningExecutionException When the restore cannot be performed safely.
     */
    public function rollback(HardeningBeforeState $before): void;
}
