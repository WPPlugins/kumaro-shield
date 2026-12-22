<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

/**
 * Remediation-action taxonomy (M4.2 planning, M4.3 execution).
 *
 * - manual_action: the required change is understood, with
 *   structured administrator instructions, but Kumaro Shield
 *   deliberately does not automate it here.
 * - unsupported_action: a self-describing placeholder recording
 *   why no safe strategy exists; it proposes nothing.
 * - automatic_action: reserved for explicitly allowlisted future
 *   strategies executed by the M4.3 executor. No production
 *   planner emits it, so it enables end-to-end execution
 *   lifecycle tests without any production automatic mutation.
 *
 * No orchestration language, no workflow engine — future
 * automatic strategies extend the allowlist and adapters, not
 * this set.
 */
final class HardeningRemediationActionType
{
    public const MANUAL_ACTION      = 'manual_action';
    public const UNSUPPORTED_ACTION = 'unsupported_action';
    public const AUTOMATIC_ACTION   = 'automatic_action';

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::MANUAL_ACTION,
            self::UNSUPPORTED_ACTION,
            self::AUTOMATIC_ACTION,
        ];
    }

    public static function is_valid(string $type): bool
    {
        return in_array($type, self::all(), true);
    }

    private function __construct()
    {
    }
}
