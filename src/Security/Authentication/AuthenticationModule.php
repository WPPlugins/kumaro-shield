<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Authentication;

use Kumaro\Shield\Module\Module;
use Kumaro\Shield\Security\Event\Persistence\PersistenceException;
use Kumaro\Shield\Security\Event\SecurityEvent;
use Kumaro\Shield\Security\Event\SecurityEventDispatcher;
use Kumaro\Shield\Security\Event\SecurityEventType;
use Kumaro\Shield\Security\Event\Severity;

/**
 * Authentication abuse observation + temporary enforcement module
 * (M3.1 observes, M3.2 enforces conservatively, M3.3 configurable).
 *
 * Observation: exactly one action hook (`wp_login_failed`) turns
 * each failed login into certain evidence (low event) plus
 * sliding-window abuse verdicts (medium threshold events, once per
 * active window). Successful logins stay unobserved (no success
 * events, no counter resets — a success must never erase attack
 * evidence). Failures arriving while our own lockout is active are
 * denial echoes, not credential evidence, and are skipped so lockout
 * duration stays deterministic.
 *
 * Enforcement: one late `authenticate` filter (priority 1000, after
 * core verification) denies actively locked sources with a generic
 * error — valid credentials cannot bypass it, unrelated results
 * pass through untouched. Network sources only, never accounts;
 * the generic `unknown` identity is observed but never blocked.
 *
 * M3.3 controls: a typed AuthenticationProtectionConfiguration
 * (read once at composition) drives threshold/window/durations/
 * quiet period, trusted-proxy resolution, and the master enable
 * switch. When disabled, observation creates no tracking state and
 * no events, enforcement passes everything through (existing
 * transient state is inert, never scanned, never deleted here;
 * persisted forensic events are preserved), and re-enabling resumes
 * deterministic evaluation of whatever unexpired state remains
 * (usually already expired — never permanent).
 *
 * Absolute boundaries: no permanent blocking, no account lockout,
 * no CAPTCHA/2FA; never sees a password; telemetry failures can
 * never break login (isolated boundaries, generic logs, no
 * identities). The M2 dispatcher itself stays fail-visible.
 */
final class AuthenticationModule implements Module
{
    /**
     * Stable machine code for the generic lockout denial error.
     */
    public const LOCKED_ERROR_CODE = 'kumaro_shield_temporarily_locked';

    /**
     * @var SecurityEventDispatcher
     */
    private $dispatcher;

    /**
     * @var LoginAbuseEvaluator
     */
    private $evaluator;

    /**
     * @var AuthenticationEnforcementPolicy
     */
    private $enforcement;

    /**
     * @var callable|null Occurrence clock: (): DateTimeImmutable.
     */
    private $clock;

    /**
     * @var ClientAddress
     */
    private $client_address;

    /**
     * @var AuthenticationProtectionConfiguration Effective protection policy.
     */
    private $protection;

    /**
     * @param callable|null $clock (): \DateTimeImmutable, UTC instant of observation.
     * @param AuthenticationProtectionConfiguration|null $protection Effective
     *     policy (threshold/window/tiers/quiet/trust/enable). Null keeps the
     *     approved M3.2 defaults with protection enabled.
     */
    public function __construct(
        SecurityEventDispatcher $dispatcher,
        LoginAttemptStore $store,
        ?callable $clock = null,
        ?ClientAddress $client_address = null,
        ?LockoutStore $lockout_store = null,
        ?AuthenticationProtectionConfiguration $protection = null
    ) {
        $this->dispatcher  = $dispatcher;
        $this->protection  = $protection ?? AuthenticationProtectionConfiguration::defaults();
        $this->evaluator   = new LoginAbuseEvaluator(
            $store,
            $this->protection->observation_window_seconds(),
            $this->protection->failure_threshold()
        );
        $this->enforcement = new AuthenticationEnforcementPolicy(
            $lockout_store ?? new WordPressTransientLockoutStore(
                null,
                null,
                $this->protection->escalation_quiet_period_seconds()
            ),
            $this->protection->lockout_durations(),
            $this->protection->escalation_quiet_period_seconds()
        );
        $this->clock         = $clock;
        $this->client_address = $client_address ?? new ClientAddress(null, $this->protection->trusted_proxies());
    }

    public function protection(): AuthenticationProtectionConfiguration
    {
        return $this->protection;
    }

    public function id(): string
    {
        return 'authentication';
    }

    public function boot(): void
    {
        if (!function_exists('add_action') || !function_exists('add_filter')) {
            return;
        }

        add_action('wp_login_failed', [$this, 'observe_failed_login']);
        add_filter('authenticate', [$this, 'check_authentication'], 1000, 1);
    }

    /**
     * WordPress `wp_login_failed` callback. Skips denial echoes from
     * our own lockout, records certain evidence, then evaluates
     * abuse — each step isolated so telemetry trouble can never
     * affect the (already decided) authentication outcome. When
     * protection is disabled, records nothing and emits nothing.
     */
    public function observe_failed_login(string $username): void
    {
        if (!$this->protection->enabled()) {
            return;
        }

        $now      = $this->now();
        $identity = $this->client_address->resolve();

        if ($this->enforcement->evaluate($identity, $now)->is_denied()) {
            return;
        }

        $attempt = new LoginAttempt($now, $identity, $username, LoginAttempt::FAILED);

        $this->dispatch_safely(
            SecurityEvent::create(
                new SecurityEventType(AuthenticationEventTypes::LOGIN_FAILED),
                Severity::low(),
                $this->id(),
                [
                    'username'  => $attempt->username(),
                    'source_ip' => $attempt->network_identity(),
                ]
            )
        );

        try {
            $this->evaluator->record_failure($attempt->network_identity(), $attempt->occurred_at());

            if (!$this->evaluator->should_emit_abuse_event($attempt->network_identity(), $now)) {
                return;
            }
        } catch (\Throwable $e) {
            error_log( // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string plus exception class token only; no message, trace, or PII); authentication itself is never affected.
                sprintf(
                    'Kumaro Shield: login attempt tracking unavailable (%s); authentication unaffected.',
                    get_class($e)
                )
            );

            return;
        }

        $this->dispatch_safely(
            SecurityEvent::create(
                new SecurityEventType(AuthenticationEventTypes::FAILURE_THRESHOLD),
                Severity::medium(),
                $this->id(),
                [
                    'source_ip'      => $attempt->network_identity(),
                    'failure_count'  => $this->evaluator->failure_count_since($attempt->network_identity(), $now),
                    'window_seconds' => $this->evaluator->window_seconds(),
                    'threshold'      => $this->evaluator->threshold(),
                ]
            )
        );

        try {
            $this->evaluator->mark_abuse_emitted($attempt->network_identity(), $now);
        } catch (\Throwable $e) {
            // Unmarked: the next failure re-evaluates and re-emits.
            // Fail-visible retry beats silent loss; no exception escapes.
            error_log( // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string plus exception class token only; no message, trace, or PII); authentication itself is never affected.
                sprintf(
                    'Kumaro Shield: abuse emission marker unavailable (%s); authentication unaffected.',
                    get_class($e)
                )
            );
        }

        $lockout_decision = $this->enforcement->enforce_lockout($attempt->network_identity(), $now);
        $locked_until     = $lockout_decision->locked_until();

        if ($lockout_decision->is_denied() && $locked_until !== null) {
            $this->dispatch_safely(
                SecurityEvent::create(
                    new SecurityEventType(AuthenticationEventTypes::SOURCE_TEMPORARILY_LOCKED),
                    Severity::medium(),
                    $this->id(),
                    [
                        'source_ip'       => $attempt->network_identity(),
                        'locked_until'    => $locked_until->format('Y-m-d H:i:s'),
                        'lockout_seconds' => $lockout_decision->retry_after_seconds(),
                    ]
                )
            );
        }
    }

    /**
     * WordPress `authenticate` filter (priority 1000: after core
     * verification, so the denial cannot be overwritten by valid
     * credentials and timing stays uniform). Passes every incoming
     * result through untouched unless this source is actively
     * locked — including null, WP_User, and unrelated WP_Error.
     * Never throws: any enforcement trouble fails open to the
     * incoming result with a generic log line.
     *
     * @param mixed $user Incoming authentication result.
     * @return mixed Same result, or a generic temporary-denial WP_Error.
     */
    public function check_authentication($user)
    {
        // Disabled protection makes existing state inert: no denial,
        // no scan, no rewrite — ordinary authentication untouched.
        if (!$this->protection->enabled()) {
            return $user;
        }

        try {
            $decision = $this->enforcement->evaluate($this->client_address->resolve(), $this->now());
        } catch (\Throwable $e) {
            error_log( // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string plus exception class token only; no message, trace, or PII); authentication itself is never affected.
                sprintf(
                    'Kumaro Shield: authentication enforcement unavailable (%s); authentication unaffected.',
                    get_class($e)
                )
            );

            return $user;
        }

        if ($decision->is_allowed()) {
            return $user;
        }

        return new \WP_Error(self::LOCKED_ERROR_CODE, $this->denial_message($decision));
    }

    /**
     * Generic denial message: temporary unavailability plus a
     * rounded retry hint. Discloses no username validity, no
     * counts, no addresses, no internals — only what the requester
     * needs to know to retry later. WordPress i18n/escaping applies
     * when available, with identical English fallbacks otherwise
     * (same precedent as other WP-boundary guards in this codebase).
     */
    private function denial_message(AuthenticationDecision $decision): string
    {
        $retry = $decision->retry_after_seconds();

        if ($retry >= 60) {
            $amount = (int) ceil($retry / 60);

            if (function_exists('_n')) {
                $message = sprintf(
                    /* translators: %d is the number of minutes until the visitor can try logging in again. */
                    _n(
                        'Login temporarily unavailable. Please try again in %d minute.',
                        'Login temporarily unavailable. Please try again in %d minutes.',
                        $amount,
                        'kumaro-shield'
                    ),
                    $amount
                );
            } else {
                $message = sprintf(
                    $amount === 1
                        ? 'Login temporarily unavailable. Please try again in %d minute.'
                        : 'Login temporarily unavailable. Please try again in %d minutes.',
                    $amount
                );
            }
        } else {
            $amount = $retry > 0 ? $retry : 1;

            if (function_exists('_n')) {
                $message = sprintf(
                    /* translators: %d is the number of seconds until the visitor can try logging in again. */
                    _n(
                        'Login temporarily unavailable. Please try again in %d second.',
                        'Login temporarily unavailable. Please try again in %d seconds.',
                        $amount,
                        'kumaro-shield'
                    ),
                    $amount
                );
            } else {
                $message = sprintf(
                    $amount === 1
                        ? 'Login temporarily unavailable. Please try again in %d second.'
                        : 'Login temporarily unavailable. Please try again in %d seconds.',
                    $amount
                );
            }
        }

        return function_exists('esc_html') ? esc_html($message) : $message;
    }

    /**
     * Isolated dispatch: M2 stays fail-visible; only this boundary
     * absorbs failures (with a generic log line) so login never breaks.
     * Broad catches here are justified by authentication correctness —
     * no identities, no payloads, no recursion.
     */
    private function dispatch_safely(SecurityEvent $event): void
    {
        try {
            $this->dispatcher->dispatch($event);
        } catch (\Throwable $e) {
            error_log( // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string plus exception class token only; no message, trace, or PII); authentication itself is never affected.
                sprintf(
                    'Kumaro Shield: security event dispatch failed (%s); authentication unaffected.',
                    get_class($e)
                )
            );
        }
    }

    private function now(): \DateTimeImmutable
    {
        $now = $this->clock !== null ? call_user_func($this->clock) : null;

        if (!($now instanceof \DateTimeImmutable)) {
            $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        }

        return $now;
    }
}
