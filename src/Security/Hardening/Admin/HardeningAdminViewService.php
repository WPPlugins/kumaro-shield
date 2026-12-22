<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Admin;

use Kumaro\Shield\Authorization\Authorization;
use Kumaro\Shield\Security\Event\Persistence\SecurityEventRepository;
use Kumaro\Shield\Security\Hardening\Credentials\ApplicationPasswordCredentialState;
use Kumaro\Shield\Security\Hardening\Execution\ApplicationPasswordExecutionFingerprint;
use Kumaro\Shield\Security\Hardening\Execution\ApplicationPasswordsHardeningAdapter;
use Kumaro\Shield\Security\Hardening\Execution\AuthenticatedXmlRpcHardeningAdapter;
use Kumaro\Shield\Security\Hardening\Execution\LoginErrorDisclosureExecutionFingerprint;
use Kumaro\Shield\Security\Hardening\Execution\LoginErrorDisclosureHardeningAdapter;
use Kumaro\Shield\Security\Hardening\Execution\HardeningAutomaticExecutionPolicy;
use Kumaro\Shield\Security\Hardening\Execution\HardeningExecutionFingerprint;
use Kumaro\Shield\Security\Hardening\HardeningAssessment;
use Kumaro\Shield\Security\Hardening\HardeningAssessmentService;
use Kumaro\Shield\Security\Hardening\HardeningCatalog;
use Kumaro\Shield\Security\Hardening\HardeningStatus;
use Kumaro\Shield\Security\Hardening\Journal\HardeningChangeJournalEntry;
use Kumaro\Shield\Security\Hardening\Journal\HardeningChangeJournalRepository;
use Kumaro\Shield\Security\Hardening\ManualRemediation\HardeningManualRemediationCase;
use Kumaro\Shield\Security\Hardening\ManualRemediation\HardeningManualRemediationRepository;
use Kumaro\Shield\Security\Hardening\Recovery\HardeningRecoveryAnalysisService;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationActionType;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationCapability;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationPlan;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationPlanningService;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationPlanStatus;
use Kumaro\Shield\Security\Hardening\Review\HardeningRecoveryDisposition;
use Kumaro\Shield\Security\Hardening\Review\HardeningRecoveryResolution;
use Kumaro\Shield\Security\Hardening\Review\HardeningRecoveryResolutionRepository;

/**
 * Hardening operations composition root (M4.8 administration).
 *
 * Collects bounded read models from the M4.1–M4.7 subsystems and
 * composes one immutable overview for the admin renderer. Read
 * only: it never executes, applies, rolls back, restores,
 * recovers, or mutates anything — it holds no executor, no
 * adapter, and no writer of any kind.
 *
 * Authorization first: an unauthorized caller receives a denied
 * overview with no data and no repository reads happen at all.
 * Every section degrades independently — one failing subsystem
 * marks its own availability flag instead of blanking the page.
 * A normal overview performs a small fixed number of bounded
 * repository reads (incomplete journals, recent resolutions,
 * open plus recent manual cases, recent hardening events) and
 * builds all joins as in-memory maps, so rendering twenty
 * incomplete entries never fans out into dozens of queries.
 */
final class HardeningAdminViewService
{
    public const INCOMPLETE_LIMIT = 20;
    public const RESOLUTION_LIMIT = 20;
    public const ACTIVE_CASE_LIMIT = 20;
    public const TERMINAL_CASE_LIMIT = 20;
    public const ACTIVITY_LIMIT = 20;

    /**
     * @var Authorization
     */
    private $authorization;

    /**
     * @var HardeningAssessmentService
     */
    private $assessments;

    /**
     * @var HardeningRemediationPlanningService
     */
    private $planning;

    /**
     * @var HardeningChangeJournalRepository
     */
    private $journal;

    /**
     * @var HardeningRecoveryAnalysisService
     */
    private $analysis;

    /**
     * @var HardeningRecoveryResolutionRepository
     */
    private $resolutions;

    /**
     * @var HardeningManualRemediationRepository
     */
    private $manual_cases;

    /**
     * @var SecurityEventRepository
     */
    private $events;

    /**
     * @var callable|null Reads the stored pilot policy flag:
     *     (): mixed. Null preserves the pre-conflict page without
     *     stored-policy awareness.
     */
    private $pilot_policy_reader;

    /**
     * @var callable|null Reads the stored Application Password policy flag:
     *     (): mixed. Null hides the Application Password section.
     */
    private $app_passwords_policy_reader;

    /**
     * @var callable|null Reads the stored generic login message policy flag:
     *     (): mixed. Null hides the login error disclosure section.
     */
    private $login_error_policy_reader;

    /**
     * @var callable|null Assesses credential existence:
     *     (): ApplicationPasswordCredentialState. Null hides the
     *     Application Password section.
     */
    private $credential_assessor;

    /**
     * @var callable|null Multisite probe: (): bool. Null reads as single-site.
     */
    private $is_multisite_fn;

    public function __construct(
        Authorization $authorization,
        HardeningAssessmentService $assessments,
        HardeningRemediationPlanningService $planning,
        HardeningChangeJournalRepository $journal,
        HardeningRecoveryAnalysisService $analysis,
        HardeningRecoveryResolutionRepository $resolutions,
        HardeningManualRemediationRepository $manual_cases,
        SecurityEventRepository $events,
        ?callable $pilot_policy_reader = null,
        ?callable $app_passwords_policy_reader = null,
        ?callable $credential_assessor = null,
        ?callable $is_multisite_fn = null,
        ?callable $login_error_policy_reader = null
    ) {
        $this->authorization       = $authorization;
        $this->assessments         = $assessments;
        $this->planning            = $planning;
        $this->journal             = $journal;
        $this->analysis            = $analysis;
        $this->resolutions         = $resolutions;
        $this->manual_cases        = $manual_cases;
        $this->events              = $events;
        $this->pilot_policy_reader = $pilot_policy_reader;
        $this->app_passwords_policy_reader = $app_passwords_policy_reader;
        $this->credential_assessor = $credential_assessor;
        $this->is_multisite_fn     = $is_multisite_fn;
        $this->login_error_policy_reader = $login_error_policy_reader;
    }

    public function overview(): HardeningAdminOverview
    {
        if (!$this->authorization->can_manage()) {
            return HardeningAdminOverview::denied();
        }

        $assessments = $this->load_assessments();
        $assessments_available = $assessments !== null;

        if (!$assessments_available) {
            $assessments = [];
        }

        $plans_by_control = $this->load_plans($assessments, $assessments_available);
        $planning_available = $plans_by_control !== null;

        if (!$planning_available) {
            $plans_by_control = [];
        }

        $entries = $this->load_incomplete();
        $journal_available = $entries !== null;

        if (!$journal_available) {
            $entries = [];
        }

        $resolutions = $this->load_resolutions();
        $resolutions_available = $resolutions !== null;

        if (!$resolutions_available) {
            $resolutions = [];
        }

        $manual = $this->load_manual_cases();
        $manual_available = $manual !== null;

        if (!$manual_available) {
            $manual = [[], []];
        }

        $activity = $this->load_activity();
        $activity_available = $activity !== null;

        if (!$activity_available) {
            $activity = [];
        }

        return $this->compose(
            $assessments,
            $assessments_available,
            $plans_by_control,
            $planning_available,
            $entries,
            $journal_available,
            $resolutions,
            $resolutions_available,
            $manual,
            $manual_available,
            $activity,
            $activity_available
        );
    }

    /**
     * The single explicit pilot affordance (M4.9 pilot), or null
     * when there is nothing to offer: unauthorized callers, a
     * compliant or unreadable pilot control, a stored-policy
     * conflict (surfaced separately), or a plan that is not
     * automatically executable never produce a form. Read only:
     * bounded assessment plus bounded plan, and never any
     * mutation, journal write, or audit event.
     */
    public function pilot_action(): ?HardeningPilotAction
    {
        $pair = $this->load_pilot_pair();

        if ($pair === null || $this->is_pilot_conflict($pair['assessment'])) {
            return null;
        }

        try {
            return HardeningPilotAction::create(
                $pair['plan']->control()->id(),
                $pair['plan']->impact(),
                $pair['plan']->reversibility(),
                HardeningExecutionFingerprint::for_plan($pair['assessment'], $pair['plan'])
            );
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * Stored-policy conflict evidence (M4.10 validation), or null
     * when there is nothing to report: the stored pilot flag is
     * enabled while the effective state stays non-compliant, so
     * another plugin or configuration is overriding the fixed
     * callback. Informational only — never an execution
     * affordance. Read only, like the action above.
     */
    public function pilot_conflict(): ?HardeningPilotConflict
    {
        $pair = $this->load_pilot_pair();

        if ($pair === null || !$this->is_pilot_conflict($pair['assessment'])) {
            return null;
        }

        try {
            return HardeningPilotConflict::create($pair['plan']->control()->id());
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * Either pilot display model for the settings page:
     * conflict evidence takes precedence over the action form,
     * so an overridden policy is never offered as a normal
     * Apply. Null when neither applies. One bounded assessment
     * plus one bounded plan per call.
     *
     * @return HardeningPilotAction|HardeningPilotConflict|null
     */
    public function pilot_display()
    {
        $pair = $this->load_pilot_pair();

        if ($pair === null) {
            return null;
        }

        if ($this->is_pilot_conflict($pair['assessment'])) {
            try {
                return HardeningPilotConflict::create($pair['plan']->control()->id());
            } catch (\Throwable $e) {
                return null;
            }
        }

        try {
            return HardeningPilotAction::create(
                $pair['plan']->control()->id(),
                $pair['plan']->impact(),
                $pair['plan']->reversibility(),
                HardeningExecutionFingerprint::for_plan($pair['assessment'], $pair['plan'])
            );
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * Either Application Password display model for the settings
     * page (M4.12): the blocked box on multisite or unknown
     * credentials, the conflict box when stored intent lacks
     * effective state, or the credential-aware action form.
     * Conflict takes precedence over the form, and the blocked
     * states take precedence over everything, so an overridden
     * policy is never offered as a normal Apply and an unknown
     * credential state is never presented as zero. Null when
     * the control is compliant, unreadable, unplannable, not
     * automatically executable, or the section is unwired.
     * One bounded assessment plus one bounded plan per call,
     * plus one bounded credential scan at most.
     *
     * @return ApplicationPasswordAction|HardeningPilotConflict|ApplicationPasswordBlocked|null
     */
    public function application_passwords_display()
    {
        if (!$this->authorization->can_manage()) {
            return null;
        }

        if ($this->app_passwords_policy_reader === null || $this->credential_assessor === null) {
            return null;
        }

        if ($this->is_multisite()) {
            return $this->blocked_for(ApplicationPasswordBlocked::REASON_MULTISITE);
        }

        $pair = $this->load_app_pair();

        if ($pair === null) {
            return null;
        }

        $stored_enabled = $this->is_app_policy_enabled();

        if ($stored_enabled && $pair['assessment']->status()->value() === HardeningStatus::NON_COMPLIANT) {
            try {
                return HardeningPilotConflict::create($pair['plan']->control()->id());
            } catch (\Throwable $e) {
                return null;
            }
        }

        $credentials = $this->fresh_credential_state();

        if ($credentials === null || $credentials->is_unknown()) {
            return $this->blocked_for(ApplicationPasswordBlocked::REASON_UNKNOWN_CREDENTIALS);
        }

        try {
            return ApplicationPasswordAction::create(
                $pair['plan']->control()->id(),
                $pair['plan']->impact(),
                $pair['plan']->reversibility(),
                ApplicationPasswordExecutionFingerprint::for_action(
                    $pair['assessment'],
                    $pair['plan'],
                    $credentials->classification(),
                    $stored_enabled
                ),
                $credentials->classification(),
                $credentials->credential_count(),
                $credentials->user_count(),
                $credentials->counts_are_displayable()
            );
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * @return ApplicationPasswordBlocked|null
     */
    private function blocked_for(string $reason)
    {
        try {
            return ApplicationPasswordBlocked::create(
                ApplicationPasswordsHardeningAdapter::CONTROL_ID,
                $reason
            );
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * Either login error disclosure display model for the
     * settings page (M4.15): the blocked box on multisite, the
     * conflict box when stored intent lacks effective state, or
     * the explicit action form. Conflict takes precedence over
     * the form, and the blocked state takes precedence over
     * everything, so an overridden policy is never offered as
     * a normal Apply. Null when the control is generic,
     * unreadable, unplannable, not automatically executable, or
     * the section is unwired. One bounded assessment plus one
     * bounded plan per call.
     *
     * @return LoginErrorDisclosureAction|HardeningPilotConflict|LoginErrorDisclosureBlocked|null
     */
    public function login_error_disclosure_display()
    {
        if (!$this->authorization->can_manage()) {
            return null;
        }

        if ($this->login_error_policy_reader === null) {
            return null;
        }

        if ($this->is_multisite()) {
            try {
                return LoginErrorDisclosureBlocked::create(
                    LoginErrorDisclosureHardeningAdapter::CONTROL_ID,
                    LoginErrorDisclosureBlocked::REASON_MULTISITE
                );
            } catch (\Throwable $e) {
                return null;
            }
        }

        $pair = $this->load_login_pair();

        if ($pair === null) {
            return null;
        }

        $stored_enabled = $this->is_login_policy_enabled();

        if ($stored_enabled && $pair['assessment']->status()->value() === HardeningStatus::NON_COMPLIANT) {
            try {
                return HardeningPilotConflict::create($pair['plan']->control()->id());
            } catch (\Throwable $e) {
                return null;
            }
        }

        try {
            return LoginErrorDisclosureAction::create(
                $pair['plan']->control()->id(),
                $pair['plan']->impact(),
                $pair['plan']->reversibility(),
                LoginErrorDisclosureExecutionFingerprint::for_action(
                    $pair['assessment'],
                    $pair['plan'],
                    $stored_enabled
                )
            );
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * Fresh non-compliant automatic pilot pair, or null when the
     * control is compliant, unreadable, unplannable, not
     * automatically executable, not allowlisted, or the caller
     * may not manage. Never throws.
     *
     * @return array{assessment:HardeningAssessment,plan:HardeningRemediationPlan}|null
     */
    private function load_pilot_pair(): ?array
    {
        if (!$this->authorization->can_manage()) {
            return null;
        }

        try {
            $assessment = $this->assessments->assess(HardeningCatalog::CONTROL_XMLRPC);
        } catch (\Throwable $e) {
            return null;
        }

        if ($assessment === null
            || $assessment->status()->value() !== HardeningStatus::NON_COMPLIANT
        ) {
            return null;
        }

        try {
            $plan = $this->planning->plan($assessment);
        } catch (\Throwable $e) {
            return null;
        }

        if (!$this->is_automatic_pilot_plan($plan)) {
            return null;
        }

        if (!HardeningAutomaticExecutionPolicy::pilot_default()->may_execute($plan->control()->id())) {
            return null;
        }

        return ['assessment' => $assessment, 'plan' => $plan];
    }

    /**
     * Whether the stored pilot policy is enabled while the fresh
     * assessment stays non-compliant: stored intent without
     * effective state. Never throws; unreadable storage reads
     * as no conflict rather than inventing one.
     */
    private function is_pilot_conflict(HardeningAssessment $assessment): bool
    {
        $reader = $this->pilot_policy_reader;

        if ($reader === null) {
            return false;
        }

        try {
            $stored = call_user_func($reader);
        } catch (\Throwable $e) {
            return false;
        }

        return AuthenticatedXmlRpcHardeningAdapter::is_policy_enabled($stored)
            && $assessment->status()->value() === HardeningStatus::NON_COMPLIANT;
    }

    private function is_automatic_pilot_plan(?HardeningRemediationPlan $plan): bool
    {
        if ($plan === null || $plan->control()->id() !== HardeningCatalog::CONTROL_XMLRPC) {
            return false;
        }

        if ($plan->status()->value() !== HardeningRemediationPlanStatus::READY
            || $plan->capability()->value() !== HardeningRemediationCapability::SUPPORTED
        ) {
            return false;
        }

        $action = $plan->action();

        return $action !== null && $action->action_type() === HardeningRemediationActionType::AUTOMATIC_ACTION;
    }

    /**
     * Fresh non-compliant automatic Application Password pair,
     * or null when the control is compliant, unreadable,
     * unplannable, not automatically executable, not
     * allowlisted, or the caller may not manage. Never throws.
     *
     * @return array{assessment:HardeningAssessment,plan:HardeningRemediationPlan}|null
     */
    private function load_app_pair(): ?array
    {
        if (!$this->authorization->can_manage()) {
            return null;
        }

        try {
            $assessment = $this->assessments->assess(ApplicationPasswordsHardeningAdapter::CONTROL_ID);
        } catch (\Throwable $e) {
            return null;
        }

        if ($assessment === null
            || $assessment->status()->value() !== HardeningStatus::NON_COMPLIANT
        ) {
            return null;
        }

        try {
            $plan = $this->planning->plan($assessment);
        } catch (\Throwable $e) {
            return null;
        }

        if (!$this->is_automatic_app_plan($plan)) {
            return null;
        }

        if (!HardeningAutomaticExecutionPolicy::pilot_default()->may_execute($plan->control()->id())) {
            return null;
        }

        return ['assessment' => $assessment, 'plan' => $plan];
    }

    private function is_automatic_app_plan(?HardeningRemediationPlan $plan): bool
    {
        if ($plan === null || $plan->control()->id() !== ApplicationPasswordsHardeningAdapter::CONTROL_ID) {
            return false;
        }

        if ($plan->status()->value() !== HardeningRemediationPlanStatus::READY
            || $plan->capability()->value() !== HardeningRemediationCapability::SUPPORTED
        ) {
            return false;
        }

        $action = $plan->action();

        return $action !== null && $action->action_type() === HardeningRemediationActionType::AUTOMATIC_ACTION;
    }

    /**
     * Fresh non-compliant automatic login error disclosure
     * pair, or null when the control is generic, unreadable,
     * unplannable, not automatically executable, not
     * allowlisted, or the caller may not manage. Never throws.
     *
     * @return array{assessment:HardeningAssessment,plan:HardeningRemediationPlan}|null
     */
    private function load_login_pair(): ?array
    {
        if (!$this->authorization->can_manage()) {
            return null;
        }

        try {
            $assessment = $this->assessments->assess(LoginErrorDisclosureHardeningAdapter::CONTROL_ID);
        } catch (\Throwable $e) {
            return null;
        }

        if ($assessment === null
            || $assessment->status()->value() !== HardeningStatus::NON_COMPLIANT
        ) {
            return null;
        }

        try {
            $plan = $this->planning->plan($assessment);
        } catch (\Throwable $e) {
            return null;
        }

        if (!$this->is_automatic_login_plan($plan)) {
            return null;
        }

        if (!HardeningAutomaticExecutionPolicy::pilot_default()->may_execute($plan->control()->id())) {
            return null;
        }

        return ['assessment' => $assessment, 'plan' => $plan];
    }

    private function is_automatic_login_plan(?HardeningRemediationPlan $plan): bool
    {
        if ($plan === null || $plan->control()->id() !== LoginErrorDisclosureHardeningAdapter::CONTROL_ID) {
            return false;
        }

        if ($plan->status()->value() !== HardeningRemediationPlanStatus::READY
            || $plan->capability()->value() !== HardeningRemediationCapability::SUPPORTED
        ) {
            return false;
        }

        $action = $plan->action();

        return $action !== null && $action->action_type() === HardeningRemediationActionType::AUTOMATIC_ACTION;
    }

    /**
     * Whether the stored generic login message policy is
     * enabled. Never throws; unreadable storage reads as
     * disabled rather than inventing intent.
     */
    private function is_login_policy_enabled(): bool
    {
        $reader = $this->login_error_policy_reader;

        if ($reader === null) {
            return false;
        }

        try {
            $stored = call_user_func($reader);
        } catch (\Throwable $e) {
            return false;
        }

        return LoginErrorDisclosureHardeningAdapter::is_policy_enabled($stored);
    }

    /**
     * Whether the stored Application Password policy is
     * enabled. Never throws; unreadable storage reads as
     * disabled rather than inventing intent.
     */
    private function is_app_policy_enabled(): bool
    {
        $reader = $this->app_passwords_policy_reader;

        if ($reader === null) {
            return false;
        }

        try {
            $stored = call_user_func($reader);
        } catch (\Throwable $e) {
            return false;
        }

        return ApplicationPasswordsHardeningAdapter::is_policy_enabled($stored);
    }

    /**
     * Fresh credential state, or null when it cannot be
     * established. Never throws; unknown stays unknown.
     */
    private function fresh_credential_state(): ?ApplicationPasswordCredentialState
    {
        $assessor = $this->credential_assessor;

        if ($assessor === null) {
            return null;
        }

        try {
            $state = call_user_func($assessor);
        } catch (\Throwable $e) {
            return ApplicationPasswordCredentialState::unknown();
        }

        if (!$state instanceof ApplicationPasswordCredentialState) {
            return ApplicationPasswordCredentialState::unknown();
        }

        return $state;
    }

    /**
     * Multisite probe. Never throws; uncertainty reads as
     * single-site so display stays informational while
     * execution still enforces its own fresh probe.
     */
    private function is_multisite(): bool
    {
        $probe = $this->is_multisite_fn;

        if ($probe === null) {
            return false;
        }

        try {
            return (bool) call_user_func($probe);
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * @return HardeningAssessment[]|null Null when assessments degraded.
     */
    private function load_assessments(): ?array
    {
        try {
            return array_values($this->assessments->assess_all());
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: hardening assessments are temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view stays visible in the server log.

            return null;
        }
    }

    /**
     * @param HardeningAssessment[] $assessments
     * @return array<string,HardeningRemediationPlan>|null Plans keyed by control id, or null when planning degraded.
     */
    private function load_plans(array $assessments, bool $assessments_available): ?array
    {
        if (!$assessments_available) {
            return null;
        }

        try {
            $plans = $this->planning->plan_all($assessments);
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: hardening remediation planning is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view stays visible in the server log.

            return null;
        }

        $by_control = [];

        foreach ($plans as $plan) {
            $by_control[$plan->control()->id()] = $plan;
        }

        return $by_control;
    }

    /**
     * @return HardeningChangeJournalEntry[]|null Null when the journal degraded.
     */
    private function load_incomplete(): ?array
    {
        try {
            return array_values($this->journal->find_incomplete(self::INCOMPLETE_LIMIT));
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: incomplete hardening attempts are temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view stays visible in the server log.

            return null;
        }
    }

    /**
     * @return HardeningRecoveryResolution[]|null Null when governance history degraded.
     */
    private function load_resolutions(): ?array
    {
        try {
            return array_values($this->resolutions->recent(self::RESOLUTION_LIMIT));
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: hardening governance history is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view stays visible in the server log.

            return null;
        }
    }

    /**
     * @return array{0:HardeningManualRemediationCase[],1:HardeningManualRemediationCase[]}|null
     *     Active cases plus bounded recent terminal cases, or null when tracking history degraded.
     */
    private function load_manual_cases(): ?array
    {
        try {
            $active = $this->manual_cases->open_cases(self::ACTIVE_CASE_LIMIT);
            $recent = $this->manual_cases->recent(self::ACTIVE_CASE_LIMIT);
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: manual remediation history is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view stays visible in the server log.

            return null;
        }

        $terminal = [];

        foreach ($recent as $case) {
            if ($case->is_terminal()) {
                $terminal[] = $case;
            }

            if (count($terminal) >= self::TERMINAL_CASE_LIMIT) {
                break;
            }
        }

        return [array_values($active), $terminal];
    }

    /**
     * @return array<int,array{title:string,occurred_at:string,detail:string|null}>|null
     */
    private function load_activity(): ?array
    {
        try {
            $events = (new RecentHardeningActivity($this->events, self::ACTIVITY_LIMIT))->recent();
        } catch (\Throwable $e) {
            error_log('Kumaro Shield: recent hardening activity is temporarily unavailable.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string); the admin sees a generic escaped notice while the degraded view stays visible in the server log.

            return null;
        }

        $presenter = new HardeningEventPresenter();
        $rows      = [];

        foreach ($events as $event) {
            try {
                $row = $presenter->present($event);
            } catch (\Throwable $e) {
                continue;
            }

            if ($row !== null) {
                $rows[] = $row;
            }
        }

        return $rows;
    }

    /**
     * @param HardeningAssessment[] $assessments
     * @param array<string,HardeningRemediationPlan> $plans_by_control
     * @param HardeningChangeJournalEntry[] $entries
     * @param HardeningRecoveryResolution[] $resolutions
     * @param array{0:HardeningManualRemediationCase[],1:HardeningManualRemediationCase[]} $manual
     * @param array<int,array{title:string,occurred_at:string,detail:string|null}> $activity
     */
    private function compose(
        array $assessments,
        bool $assessments_available,
        array $plans_by_control,
        bool $planning_available,
        array $entries,
        bool $journal_available,
        array $resolutions,
        bool $resolutions_available,
        array $manual,
        bool $manual_available,
        array $activity,
        bool $activity_available
    ): HardeningAdminOverview {
        $active_cases   = $manual[0];
        $terminal_cases = $manual[1];

        $active_controls = [];

        foreach ($active_cases as $case) {
            $active_controls[$case->control_id()] = true;
        }

        $controls      = [];
        $compliant     = 0;
        $non_compliant = 0;
        $indeterminate = 0;
        $unsupported   = 0;

        foreach ($assessments as $assessment) {
            $status = $assessment->status()->value();

            if ($status === HardeningStatus::COMPLIANT) {
                $compliant++;
            } elseif ($status === HardeningStatus::NON_COMPLIANT) {
                $non_compliant++;
            } elseif ($status === HardeningStatus::UNSUPPORTED) {
                $unsupported++;
            } else {
                $indeterminate++;
            }

            $control_id = $assessment->control()->id();
            $plan       = isset($plans_by_control[$control_id]) ? $plans_by_control[$control_id] : null;

            try {
                $controls[] = HardeningAdminControlRow::create(
                    $assessment->control(),
                    $assessment,
                    $plan,
                    HardeningAttention::for_control($assessment, isset($active_controls[$control_id]))
                );
            } catch (\Throwable $e) {
                continue;
            }
        }

        $summary = $assessments_available
            ? HardeningAdminSummary::create(
                count($assessments),
                $compliant,
                $non_compliant,
                $indeterminate,
                $unsupported
            )
            : HardeningAdminSummary::empty();

        $resolutions_by_journal = [];

        foreach ($resolutions as $resolution) {
            $resolutions_by_journal[$resolution->journal_id()] = $resolution;
        }

        $cases_by_resolution = [];

        foreach ($active_cases as $case) {
            $cases_by_resolution[$case->resolution_id()] = $case;
        }

        foreach ($terminal_cases as $case) {
            if (!isset($cases_by_resolution[$case->resolution_id()])) {
                $cases_by_resolution[$case->resolution_id()] = $case;
            }
        }

        $attempts              = [];
        $unresolved_analyses   = [];
        $trackable_resolutions = [];

        foreach ($entries as $entry) {
            if (!$entry->status()->is_started()) {
                continue;
            }

            try {
                $analysis = $this->analysis->analyze($entry);
            } catch (\Throwable $e) {
                $analysis = null;
            }

            $journal_id = $entry->id();
            $resolution = isset($resolutions_by_journal[$journal_id]) ? $resolutions_by_journal[$journal_id] : null;
            $manual_case = null;

            if ($resolution !== null && isset($cases_by_resolution[$resolution->resolution_id()])) {
                $manual_case = $cases_by_resolution[$resolution->resolution_id()];
            }

            $has_active_case = $manual_case !== null && !$manual_case->is_terminal();

            try {
                $attempts[] = HardeningAdminAttemptRow::create(
                    $journal_id,
                    $entry->control_id(),
                    $this->control_title($assessments, $entry->control_id()),
                    $entry->started_at(),
                    $entry->desired_state_code(),
                    $analysis,
                    $resolution,
                    $manual_case,
                    HardeningAttention::for_attempt($analysis, $resolution !== null, $has_active_case)
                );
            } catch (\Throwable $e) {
                continue;
            }

            if ($analysis !== null && $resolution === null) {
                $unresolved_analyses[] = $analysis;
            }
        }

        foreach ($resolutions as $resolution) {
            if ($resolution->disposition()->value() === HardeningRecoveryDisposition::MANUAL_REMEDIATION_REQUIRED
                && !isset($cases_by_resolution[$resolution->resolution_id()])
            ) {
                $trackable_resolutions[] = $resolution;
            }
        }

        return HardeningAdminOverview::create(
            $summary,
            $controls,
            $attempts,
            $unresolved_analyses,
            $resolutions,
            $trackable_resolutions,
            $active_cases,
            $terminal_cases,
            $activity,
            $assessments_available,
            $planning_available,
            $journal_available,
            $resolutions_available,
            $manual_available,
            $activity_available
        );
    }

    /**
     * @param HardeningAssessment[] $assessments
     */
    private function control_title(array $assessments, string $control_id): string
    {
        foreach ($assessments as $assessment) {
            if ($assessment->control()->id() === $control_id) {
                return $assessment->control()->title();
            }
        }

        return $control_id;
    }
}
