<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Remediation;

use Kumaro\Shield\Security\Hardening\HardeningCatalog;

/**
 * Default remediation-planning composition root (M4.2 planning).
 *
 * One explicit planner per M4.1 control, built from the same
 * control definitions the assessment catalog owns — controls
 * stay single-sourced. The honest outcome of this milestone is
 * visible here: two deterministic manual proposals and three
 * deterministic unsupported verdicts, zero automatically
 * executable remediations. That is the safety architecture
 * working, not a gap.
 */
final class HardeningRemediationCatalog
{
    /**
     * One planner per control, in control order.
     *
     * @return HardeningRemediationPlanner[]
     */
    public static function planners(): array
    {
        $controls = [];

        foreach (HardeningCatalog::controls() as $control) {
            $controls[$control->id()] = $control;
        }

        return [
            new DebugDisplayRemediationPlanner($controls[HardeningCatalog::CONTROL_DEBUG_DISPLAY]),
            new FileEditingRemediationPlanner($controls[HardeningCatalog::CONTROL_FILE_EDITING]),
            new CoreAutoUpdatesRemediationPlanner($controls[HardeningCatalog::CONTROL_CORE_AUTO_UPDATES]),
            new XmlRpcRemediationPlanner($controls[HardeningCatalog::CONTROL_XMLRPC]),
            new EnvironmentTypeRemediationPlanner($controls[HardeningCatalog::CONTROL_ENVIRONMENT]),
            new ApplicationPasswordsRemediationPlanner($controls[HardeningCatalog::CONTROL_APPLICATION_PASSWORDS]),
            new LoginErrorDisclosureRemediationPlanner($controls[HardeningCatalog::CONTROL_LOGIN_ERROR_DISCLOSURE]),
        ];
    }

    /**
     * Registry pre-filled with the default planners, sealed.
     */
    public static function registry(): HardeningRemediationPlannerRegistry
    {
        $registry = new HardeningRemediationPlannerRegistry();

        foreach (self::planners() as $planner) {
            $registry->register($planner);
        }

        $registry->seal();

        return $registry;
    }

    /**
     * Ready-to-plan service. Planning needs no environment and no
     * WordPress state — it is a pure function of assessments.
     */
    public static function planning_service(): HardeningRemediationPlanningService
    {
        return new HardeningRemediationPlanningService(self::registry());
    }

    private function __construct()
    {
    }
}
