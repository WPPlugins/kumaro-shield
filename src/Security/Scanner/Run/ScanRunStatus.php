<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Scanner\Run;

/**
 * Scan-run lifecycle statuses and legal transitions (M5.3).
 *
 * QUEUED → RUNNING → PAUSED is the ordinary working loop;
 * RUNNING also terminates to COMPLETED / PARTIAL / FAILED, and
 * QUEUED / RUNNING / PAUSED may be CANCELLED. Terminal states have
 * no outgoing transitions: only a brand-new ScanRun may scan again,
 * so a cancelled or finished scan can never resurrect.
 */
final class ScanRunStatus
{
    public const QUEUED    = 'queued';
    public const RUNNING   = 'running';
    public const PAUSED    = 'paused';
    public const COMPLETED = 'completed';
    public const PARTIAL   = 'partial';
    public const FAILED    = 'failed';
    public const CANCELLED = 'cancelled';

    /**
     * QUEUED → RUNNING → PAUSED is the working loop; RUNNING
     * terminates or pauses, and PAUSED may close terminally
     * (hard-limit and failure publishes operate on the paused
     * pre-batch state) or resume working.
     *
     * @return array<string,string[]>
     */
    public static function legal_transitions(): array
    {
        return [
            self::QUEUED    => [self::RUNNING, self::CANCELLED, self::FAILED],
            self::RUNNING   => [self::PAUSED, self::COMPLETED, self::PARTIAL, self::FAILED, self::CANCELLED],
            self::PAUSED    => [self::RUNNING, self::COMPLETED, self::PARTIAL, self::FAILED, self::CANCELLED],
            self::COMPLETED => [],
            self::PARTIAL   => [],
            self::FAILED    => [],
            self::CANCELLED => [],
        ];
    }

    public static function is_valid(string $status): bool
    {
        return array_key_exists($status, self::legal_transitions());
    }

    public static function can_transition(string $from, string $to): bool
    {
        $map = self::legal_transitions();

        if (!array_key_exists($from, $map)) {
            return false;
        }

        return in_array($to, $map[$from], true);
    }

    /**
     * @throws ScanRunException On unknown statuses or illegal moves.
     */
    public static function assert_transition(string $from, string $to): void
    {
        if (!self::is_valid($from) || !self::is_valid($to)) {
            throw new ScanRunException('Unknown scan-run status.');
        }

        if (!self::can_transition($from, $to)) {
            throw new ScanRunException(
                sprintf('Illegal scan-run transition from %s to %s.', $from, $to) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- FP: rejected-value validation diagnostic; reaches only the escaped activation wp_die, debug.log, or the generic fatal handler.
            );
        }
    }

    public static function is_terminal(string $status): bool
    {
        return $status === self::COMPLETED
            || $status === self::PARTIAL
            || $status === self::FAILED
            || $status === self::CANCELLED;
    }
}
