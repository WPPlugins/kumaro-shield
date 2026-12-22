<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\WafEnforcement;

/**
 * Sole WordPress denial-response adapter (M6.10, commitment
 * semantics hardened in M6.11).
 *
 * This is the ONLY production file allowed to terminate a
 * request or write a denial response — enforced
 * structurally. It renders a plan into status, content
 * type, cache policy, and a minimal generic body, then
 * transmits exactly once. Rendered output carries the
 * fixed denial message plus the opaque request ID and
 * nothing else: no rule IDs, evidence codes, targets,
 * paths, payloads, confidence values, or internal reasons
 * ever reach the requester.
 *
 * Commitment order is fixed: render → transmit bytes →
 * committed callback → halt. Telemetry lives behind the
 * callback so a persistence failure can never weaken the
 * already-made denial, and the denial never depends on
 * telemetry availability. Before commitment, any unsafe
 * condition (headers already sent) fails open instead of
 * corrupting the response.
 *
 * Termination lives here and nowhere else: domain and
 * runtime classes contain no exit/die/response calls.
 * Production never constructs this adapter in M6.10/M6.11,
 * so the transmit path is unreachable outside controlled
 * tests and validation scaffolds, which inject a capturing
 * transmitter instead of touching headers.
 */
final class WafBlockResponseExecutor
{
    /**
     * @var callable|null Test transmitter: (array $transmission): void.
     *     Null means real terminal transmission.
     */
    private $transmitter;

    /**
     * @var callable|null Headers probe: (): bool, true when headers
     *     are already sent. Null uses the native probe. Tests
     *     inject true to prove fail-open before commitment.
     */
    private $headers_probe;

    /**
     * @var callable|null Committed callback: (array $transmission): void,
     *     invoked after bytes are committed (or captured) and
     *     before halting. Owns post-commitment telemetry; its
     *     failure never weakens the denial.
     */
    private $on_committed;

    /**
     * @var bool Single-execution guard: one adapter instance
     *     denies at most once.
     */
    private $executed = false;

    /**
     * @param callable|null $transmitter Captures the rendered
     *     transmission for controlled tests instead of sending
     *     headers and halting. Production never passes one.
     * @param callable|null $headers_probe Overrides headers-sent
     *     detection in tests. Production never passes one.
     * @param callable|null $on_committed Post-commitment hook
     *     (telemetry). Production wiring is M6.11+ scope.
     */
    public function __construct(
        ?callable $transmitter = null,
        ?callable $headers_probe = null,
        ?callable $on_committed = null
    ) {
        $this->transmitter  = $transmitter;
        $this->headers_probe = $headers_probe;
        $this->on_committed = $on_committed;
    }

    /**
     * Pure rendering: status, content type, cache policy, and
     * body for the plan's context. No headers sent, no output
     * produced, no termination. Safe to call anywhere, fully
     * tested.
     *
     * @return array{status:int,content_type:string,cache_control:string,body:string}
     */
    public function render(WafBlockResponsePlan $plan): array
    {
        $message = 'Request denied by the site security policy.';
        $reference = ' Reference ID: ' . $plan->request_id() . '.';

        switch ($plan->response_context()) {
            case WafBlockResponsePlan::CONTEXT_REST:
            case WafBlockResponsePlan::CONTEXT_AJAX:
                $encoded = json_encode([
                    'code'       => 'request_denied',
                    'message'    => $message,
                    'request_id' => $plan->request_id(),
                ]);

                return [
                    'status'        => $plan->status_code(),
                    'content_type'  => 'application/json; charset=UTF-8',
                    'cache_control' => 'no-store',
                    'body'          => is_string($encoded) ? $encoded : '{}',
                ];

            case WafBlockResponsePlan::CONTEXT_XMLRPC:
                return [
                    'status'        => $plan->status_code(),
                    'content_type'  => 'text/xml; charset=UTF-8',
                    'cache_control' => 'no-store',
                    'body'          => '<?xml version="1.0"?><methodResponse><fault><value><struct>'
                        . '<member><name>faultCode</name><value><int>403</int></value></member>'
                        . '<member><name>faultString</name><value><string>'
                        . 'Request denied by the site security policy. Reference ID: '
                        . $plan->request_id()
                        . '.</string></value></member>'
                        . '</struct></value></fault></methodResponse>',
                ];

            case WafBlockResponsePlan::CONTEXT_HEAD:
                return [
                    'status'        => $plan->status_code(),
                    'content_type'  => 'text/html; charset=UTF-8',
                    'cache_control' => 'no-store',
                    'body'          => '',
                ];

            default:
                return [
                    'status'        => $plan->status_code(),
                    'content_type'  => 'text/html; charset=UTF-8',
                    'cache_control' => 'no-store',
                    'body'          => '<!doctype html><html lang="en"><head>'
                        . '<meta charset="utf-8"><title>Request denied</title></head>'
                        . '<body><p>' . $message . $reference . '</p></body></html>',
                ];
        }
    }

    /**
     * Execute the denial exactly once: render, transmit, run
     * the committed hook, halt. Unsafe pre-commit conditions
     * (headers already sent) fail open with an exception
     * before anything is written — the caller continues the
     * request normally instead. A second call on the same
     * instance is a composition error and fails loudly.
     * Production never reaches this method in M6.10/M6.11
     * outside the temporary validation scaffold.
     *
     * @throws \RuntimeException On unsafe commitment conditions.
     * @throws \LogicException On a second execution attempt.
     */
    public function execute(WafBlockResponsePlan $plan): void
    {
        if ($this->executed) {
            throw new \LogicException('Denial response already executed for this instance.');
        }

        $this->executed = true;

        if ($this->headers_sent()) {
            throw new \RuntimeException('Cannot safely deny: output already started.');
        }

        $rendered = $this->render($plan);

        if ($this->transmitter !== null) {
            call_user_func($this->transmitter, $rendered);
            $this->committed($rendered);

            return;
        }

        status_header($rendered['status']);
        header('Content-Type: ' . $rendered['content_type']);
        header('Cache-Control: ' . $rendered['cache_control']);

        if ($rendered['body'] !== '') {
            $this->emit_body($rendered['body'], $plan->response_context());
        }

        $this->committed($rendered);

        exit;
    }

    /**
     * Context-appropriate output boundary for denial bodies.
     *
     * HTML and XML-RPC bodies are fixed markup plus the validated
     * opaque request ID (charset [A-Za-z0-9_-], safe in text);
     * JSON bodies are json_encode output. Declarations (doctype,
     * XML prolog) emit as static literals so filtering can never
     * strip them; the remainder passes through an explicit
     * per-context allowlist preserving authorized markup. JSON
     * bodies emit the json_encode bytes directly: wp_kses is an
     * HTML filter, not a JSON encoder, and would corrupt bytes
     * containing '&', '>' or '<'. Requires wp_kses at
     * terminal-transmission time for HTML/XML; capture-based
     * tests never reach this path (transmitter).
     */
    private function emit_body(string $body, string $context): void
    {
        if ($context === WafBlockResponsePlan::CONTEXT_XMLRPC) {
            echo '<?xml version="1.0"?>';
            echo wp_kses(
                self::strip_prefix($body, '<?xml version="1.0"?>'),
                self::xml_kses_allowlist()
            );

            return;
        }

        if ($context === WafBlockResponsePlan::CONTEXT_REST
            || $context === WafBlockResponsePlan::CONTEXT_AJAX
        ) {
            // JSON boundary: $body is json_encode output (render()),
            // which is the real encoding for this context. wp_kses is
            // an HTML filter and must never encode JSON: it rewrites
            // '&', '>' and '<', corrupting payload bytes.
            echo $body; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- FP: json_encode output is the encoding boundary; wp_kses would corrupt JSON bytes.

            return;
        }

        echo '<!doctype html>';
        echo wp_kses(
            self::strip_prefix($body, '<!doctype html>'),
            self::html_kses_allowlist()
        );
    }

    /**
     * @return array<string,array<string,bool>>
     */
    public static function html_kses_allowlist(): array
    {
        return [
            'html'  => ['lang' => true],
            'head'  => [],
            'meta'  => ['charset' => true],
            'title' => [],
            'body'  => [],
            'p'     => [],
        ];
    }

    /**
     * @return array<string,array<string,bool>>
     */
    public static function xml_kses_allowlist(): array
    {
        // Keys must be lowercase: wp_kses looks up tags via
        // strtolower($elem), so a camelCase key never matches and
        // the tag is stripped (output case is preserved).
        return [
            'methodresponse' => [],
            'fault'          => [],
            'value'          => [],
            'struct'         => [],
            'member'         => [],
            'name'           => [],
            'string'         => [],
            'int'            => [],
        ];
    }

    /**
     * Remove a known declaration prefix when present; return the
     * input unchanged otherwise (defensive: filtering then applies
     * to the whole body rather than failing).
     */
    public static function strip_prefix(string $body, string $prefix): string
    {
        if ($prefix !== '' && strpos($body, $prefix) === 0) {
            return substr($body, strlen($prefix));
        }

        return $body;
    }

    private function headers_sent(): bool
    {
        if ($this->headers_probe !== null) {
            return (bool) call_user_func($this->headers_probe);
        }

        return headers_sent();
    }

    /**
     * Post-commitment hook (blocked telemetry). Runs after
     * bytes are committed and before halting; its failure
     * is absorbed into a fixed log line because the denial
     * stands regardless — telemetry availability must never
     * determine whether an attack is blocked.
     *
     * @param array<string,mixed> $transmission
     */
    private function committed(array $transmission): void
    {
        if ($this->on_committed === null) {
            return;
        }

        try {
            call_user_func($this->on_committed, $transmission);
        } catch (\Throwable $failure) {
            unset($failure);

            error_log('Kumaro Shield: WAF denial telemetry failed; denial stands.'); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fail-visible server-log-only diagnostic (fixed string; denial stands); WAF telemetry loss must stay visible, never weaken the denial.
        }
    }
}
