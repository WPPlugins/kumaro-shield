<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\AbuseRuntime;

use Kumaro\Shield\Security\AbuseShadow\M7ShadowResult;
use Kumaro\Shield\Security\AbuseShadow\ShadowAction;

/**
 * Bounded shadow telemetry decision (M7.12).
 *
 * Pure admission plus closed context for the single
 * hypothetical event type `abuse.shadow_action`. The event
 * means only: under the supplied internal shadow policy
 * and authority package, this request would have
 * satisfied the hypothetical restrictive authorization
 * model. It never implies an actual restriction — the
 * effective action is always MONITOR and no executor,
 * response writer, delay, or denial exists.
 *
 * Admission (all three required):
 * - would_action != MONITOR, AND
 * - authorization_passed = true, AND
 * - effective_action = MONITOR.
 *
 * Anything quieter emits nothing: zero telemetry on
 * ordinary requests. At most one shadow row per request;
 * the existing M7 primary monitor event is never
 * suppressed by shadow and never suppresses shadow —
 * monitor logic is byte-identical with shadow OFF or ON,
 * so per-request M7 rows are at most two (one primary +
 * one shadow), each independently capped at one.
 *
 * Context is closed and bounded: hypothetical posture,
 * lineage, and gate trail only. No actor key, raw IP,
 * path/URL, query/POST/JSON/body, cookie, Authorization,
 * password/token, user agent, username, email, or user ID
 * exists here — those are unrepresentable in the shadow
 * result and therefore cannot appear in the output. No
 * opaque request identifier is carried (none is needed;
 * correlation uses the M2 event row itself).
 */
final class AbuseShadowEventBuilder
{
    /**
     * Single hypothetical shadow event type.
     */
    public const SHADOW_ACTION = 'abuse.shadow_action';

    /**
     * Strict per-request shadow-event cap.
     */
    public const MAX_M7_SHADOW_EVENTS_PER_REQUEST = 1;

    /**
     * @var array<int,string>
     */
    private const ALL = [
        self::SHADOW_ACTION,
    ];

    private function __construct()
    {
    }

    /**
     * @return array<int,string>
     */
    public static function all(): array
    {
        return self::ALL;
    }

    public static function is_valid(string $value): bool
    {
        return in_array($value, self::ALL, true);
    }

    /**
     * Admission: a meaningful hypothetical restrictive
     * result only. Quiet, failed, or error results emit
     * nothing.
     */
    public static function should_emit(M7ShadowResult $shadow): bool
    {
        return $shadow->would_action() !== ShadowAction::MONITOR
            && $shadow->has_authorization_passed()
            && $shadow->effective_action() === ShadowAction::MONITOR;
    }

    /**
     * Decide the single bounded shadow row, or null when
     * the result is not admission-worthy.
     *
     * @return array{type:string,severity:string,context:array<string,int|string|bool|array<int,string>>}|null
     */
    public static function decide(M7ShadowResult $shadow): ?array
    {
        if (!self::should_emit($shadow)) {
            return null;
        }

        return [
            'type'     => self::SHADOW_ACTION,
            'severity' => 'low',
            'context'  => self::build_context($shadow),
        ];
    }

    /**
     * Closed bounded context: posture, lineage, gate trail.
     *
     * @return array<string,int|string|bool|array<int,string>>
     */
    public static function build_context(M7ShadowResult $shadow): array
    {
        $models = $shadow->model_versions();

        return [
            'would_action'         => $shadow->would_action(),
            'authorization_passed' => $shadow->has_authorization_passed(),
            'effective_action'     => $shadow->effective_action(),
            'request_authority'    => $shadow->request_authority(),
            'failed_gate_codes'    => $shadow->failed_gate_codes(),
            'reason_codes'         => $shadow->reason_codes(),
            'policy_version'       => $shadow->policy_version(),
            'candidate_revision'   => $shadow->candidate_revision(),
            'candidate_id'         => $shadow->candidate_id(),
            'duration_class'       => $shadow->duration()->class(),
            'duration_seconds'     => $shadow->duration()->seconds(),
            'classifier_version'   => isset($models['classifier']) ? (int) $models['classifier'] : 0,
            'frequency_version'    => isset($models['frequency']) ? (int) $models['frequency'] : 0,
            'probing_version'      => isset($models['probing']) ? (int) $models['probing'] : 0,
            'reputation_version'   => isset($models['reputation']) ? (int) $models['reputation'] : 0,
            'risk_version'         => isset($models['risk']) ? (int) $models['risk'] : 0,
            'shadow_mode'          => $shadow->mode(),
        ];
    }
}
