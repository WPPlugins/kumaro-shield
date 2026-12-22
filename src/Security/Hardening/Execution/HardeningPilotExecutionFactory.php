<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Hardening\Execution;

use Kumaro\Shield\Authorization\Authorization;
use Kumaro\Shield\Security\Hardening\HardeningAssessmentService;
use Kumaro\Shield\Security\Hardening\HardeningCatalog;
use Kumaro\Shield\Security\Hardening\Journal\HardeningChangeJournalRepository;
use Kumaro\Shield\Security\Hardening\Journal\HardeningJournalStatePolicy;
use Kumaro\Shield\Security\Hardening\Remediation\HardeningRemediationPlanningService;

/**
 * Lazy pilot execution composition (M4.9 pilot).
 *
 * The single production place allowed to construct the
 * mutation graph: the pilot adapter, the pilot allowlist
 * policy, the executor with its mandatory durable journal,
 * and the execution controller. Construction happens only
 * when the factory methods run — which production invokes
 * solely on the explicit administrator execution path, after
 * capability checks — never on page views, normal admin
 * loads, cron, or public requests.
 */
final class HardeningPilotExecutionFactory
{
    /**
     * The single automatically executable control (M4.9 pilot).
     */
    public static function pilot_control_id(): string
    {
        return AuthenticatedXmlRpcHardeningAdapter::CONTROL_ID;
    }

    /**
     * The second automatically executable control (M4.12).
     */
    public static function application_passwords_control_id(): string
    {
        return ApplicationPasswordsHardeningAdapter::CONTROL_ID;
    }

    /**
     * The third automatically executable control (M4.15).
     */
    public static function login_error_disclosure_control_id(): string
    {
        return LoginErrorDisclosureHardeningAdapter::CONTROL_ID;
    }

    /**
     * All automatically executable controls, in allowlist order.
     *
     * @return string[]
     */
    public static function automatic_control_ids(): array
    {
        return [self::pilot_control_id(), self::application_passwords_control_id(), self::login_error_disclosure_control_id()];
    }

    public static function create_policy(): HardeningAutomaticExecutionPolicy
    {
        return HardeningAutomaticExecutionPolicy::pilot_default();
    }

    public static function create_state_policy(): HardeningJournalStatePolicy
    {
        return HardeningJournalStatePolicy::pilot_defaults();
    }

    public static function create_adapter(): AuthenticatedXmlRpcHardeningAdapter
    {
        return new AuthenticatedXmlRpcHardeningAdapter();
    }

    public static function create_application_passwords_adapter(): ApplicationPasswordsHardeningAdapter
    {
        return new ApplicationPasswordsHardeningAdapter();
    }

    public static function create_login_error_disclosure_adapter(): LoginErrorDisclosureHardeningAdapter
    {
        return new LoginErrorDisclosureHardeningAdapter();
    }

    /**
     * One narrow adapter per automatically executable control.
     *
     * @return HardeningMutationAdapter[]
     */
    public static function create_adapters(): array
    {
        return [self::create_adapter(), self::create_application_passwords_adapter(), self::create_login_error_disclosure_adapter()];
    }

    /**
     * Compose the pilot controller over caller-supplied
     * services. The journal is mandatory: a null journal means
     * no production mutation path is built here.
     *
     * @throws \InvalidArgumentException When no journal is supplied.
     */
    public static function create_controller(
        Authorization $authorization,
        HardeningAssessmentService $assessments,
        HardeningRemediationPlanningService $planning,
        HardeningMutationAdapter $adapter,
        HardeningExecutionAuditRecorder $audit,
        ?HardeningChangeJournalRepository $journal
    ): HardeningExecutionController {
        if ($journal === null) {
            throw new \InvalidArgumentException(
                'Pilot execution requires a durable change journal.'
            );
        }

        $executor = new HardeningRemediationExecutor(
            $assessments,
            $planning,
            self::create_policy(),
            [$adapter],
            $audit,
            $journal
        );

        return new HardeningExecutionController($authorization, $assessments, $planning, $executor);
    }

    /**
     * Compose the credential-aware controller for the
     * application_passwords control over caller-supplied
     * services. The journal stays mandatory. The credential
     * assessor, stored policy read, and multisite probe arrive
     * as explicit callables so this factory performs no option,
     * user, or filter reads of its own — production supplies
     * WordPress-backed seams at composition time, tests supply
     * deterministic doubles. Like the pilot path, construction
     * happens only on the explicit administrator execution
     * path, after capability checks.
     *
     * @param callable $credential_assessor  (): ApplicationPasswordCredentialState.
     * @param callable $stored_policy_reader (): mixed raw stored policy value.
     * @param callable $is_multisite_fn      (): bool.
     *
     * @throws \InvalidArgumentException When no journal is supplied.
     */
    public static function create_application_passwords_controller(
        Authorization $authorization,
        HardeningAssessmentService $assessments,
        HardeningRemediationPlanningService $planning,
        HardeningMutationAdapter $adapter,
        HardeningExecutionAuditRecorder $audit,
        ?HardeningChangeJournalRepository $journal,
        callable $credential_assessor,
        callable $stored_policy_reader,
        callable $is_multisite_fn
    ): HardeningExecutionController {
        if ($journal === null) {
            throw new \InvalidArgumentException(
                'Application Password execution requires a durable change journal.'
            );
        }

        $executor = new HardeningRemediationExecutor(
            $assessments,
            $planning,
            self::create_policy(),
            [$adapter],
            $audit,
            $journal
        );

        $gate = new ApplicationPasswordRemediationGate(
            $authorization,
            $assessments,
            $planning,
            $executor,
            $credential_assessor,
            $stored_policy_reader,
            $is_multisite_fn
        );

        return new HardeningExecutionController($authorization, $assessments, $planning, $executor, $gate);
    }

    /**
     * Compose the multisite-aware controller for the
     * login_error_disclosure control over caller-supplied
     * services. The journal stays mandatory. The stored policy
     * read and multisite probe arrive as explicit callables so
     * this factory performs no option, user, or filter reads of
     * its own — production supplies WordPress-backed seams at
     * composition time, tests supply deterministic doubles.
     * Like the other automatic paths, construction happens only
     * on the explicit administrator execution path, after
     * capability checks.
     *
     * @param callable $stored_policy_reader (): mixed raw stored policy value.
     * @param callable $is_multisite_fn      (): bool.
     *
     * @throws \InvalidArgumentException When no journal is supplied.
     */
    public static function create_login_error_disclosure_controller(
        Authorization $authorization,
        HardeningAssessmentService $assessments,
        HardeningRemediationPlanningService $planning,
        HardeningMutationAdapter $adapter,
        HardeningExecutionAuditRecorder $audit,
        ?HardeningChangeJournalRepository $journal,
        callable $stored_policy_reader,
        callable $is_multisite_fn
    ): HardeningExecutionController {
        if ($journal === null) {
            throw new \InvalidArgumentException(
                'Login error disclosure execution requires a durable change journal.'
            );
        }

        $executor = new HardeningRemediationExecutor(
            $assessments,
            $planning,
            self::create_policy(),
            [$adapter],
            $audit,
            $journal
        );

        $gate = new LoginErrorDisclosureRemediationGate(
            $authorization,
            $assessments,
            $planning,
            $executor,
            $stored_policy_reader,
            $is_multisite_fn
        );

        return new HardeningExecutionController($authorization, $assessments, $planning, $executor, null, $gate);
    }

    private function __construct()
    {
    }
}
