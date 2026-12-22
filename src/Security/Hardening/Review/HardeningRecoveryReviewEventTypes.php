<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Review;

/**
 * Review-governance audit event types (M4.6).
 *
 * Emitted only after a durable resolution exists — never
 * for views, denials, stale submissions, or rejected
 * dispositions.
 */
final class HardeningRecoveryReviewEventTypes
{
    public const RECOVERY_REVIEW_RESOLVED = 'hardening.recovery_review_resolved';

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return [
            self::RECOVERY_REVIEW_RESOLVED,
        ];
    }

    private function __construct()
    {
    }
}
