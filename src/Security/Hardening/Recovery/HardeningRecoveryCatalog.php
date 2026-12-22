<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Recovery;

use Kumaro\Shield\Security\Hardening\HardeningAssessmentService;
use Kumaro\Shield\Security\Hardening\HardeningCatalog;
use Kumaro\Shield\Security\Hardening\Journal\HardeningChangeJournalRepository;

/**
 * Default recovery-analysis composition root (M4.5 reasoning).
 *
 * Seven explicit control-specific policies, all inherently
 * unsafe for automated restoration, none potentially
 * recoverable: two manual-review-only, five not eligible.
 * No discovery, no reflection, no wildcard — every entry is
 * constructed here in control order.
 */
final class HardeningRecoveryCatalog
{
    /**
     * One policy per control, in control order.
     *
     * @return HardeningRecoveryPolicy[]
     */
    public static function policies(): array
    {
        return [
            new DebugDisplayRecoveryPolicy(),
            new FileEditingRecoveryPolicy(),
            new CoreAutoUpdatesRecoveryPolicy(),
            new XmlRpcRecoveryPolicy(),
            new EnvironmentTypeRecoveryPolicy(),
            new ApplicationPasswordsRecoveryPolicy(),
            new LoginErrorDisclosureRecoveryPolicy(),
        ];
    }

    /**
     * Registry pre-filled with the default policies, sealed.
     */
    public static function registry(): HardeningRecoveryPolicyRegistry
    {
        $registry = new HardeningRecoveryPolicyRegistry();

        foreach (self::policies() as $policy) {
            $registry->register($policy);
        }

        $registry->seal();

        return $registry;
    }

    /**
     * Ready-to-analyze service over live WordPress state. Tests
     * pass an explicit assessment service instead.
     */
    public static function create_service(HardeningChangeJournalRepository $journal): HardeningRecoveryAnalysisService
    {
        return new HardeningRecoveryAnalysisService(
            $journal,
            HardeningCatalog::create_service(),
            self::registry()
        );
    }

    /**
     * Number of production controls holding a potentially
     * recoverable eligibility. Always zero in M4.5.
     */
    public static function potentially_recoverable_count(): int
    {
        $count = 0;

        foreach (self::policies() as $policy) {
            if ($policy->eligibility()->value() === HardeningRecoveryEligibility::POTENTIALLY_RECOVERABLE) {
                $count++;
            }
        }

        return $count;
    }

    private function __construct()
    {
    }
}
