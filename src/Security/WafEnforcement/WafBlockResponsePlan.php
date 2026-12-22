<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\WafEnforcement;

use Kumaro\Shield\Security\Firewall\RequestContext;
use Kumaro\Shield\Security\Firewall\RouteClass;
use Kumaro\Shield\Security\Firewall\WafEnforcementResult;

/**
 * Immutable denial response plan (M6.10).
 *
 * Describes a denial without performing one: fixed 403
 * status, one generic message code, the opaque request ID
 * for support correlation, and a closed response context
 * derived from routing (never negotiated from client
 * preferences). Plans exist only for eligible enforcement
 * outcomes — construction from anything else throws — and
 * only the narrow response adapter may execute them.
 * No rule IDs, evidence codes, targets, paths, payloads,
 * confidence values, or internal reasons cross this
 * boundary toward the requester.
 */
final class WafBlockResponsePlan
{
    /**
     * Deterministic denial status. 403 (not 429: rate
     * limiting belongs to M7, and this is policy denial,
     * not throttling).
     */
    public const STATUS_DENIED = 403;

    /**
     * Sole generic message code. One neutral denial message
     * exists; no per-rule or per-reason user text.
     */
    public const MESSAGE_REQUEST_DENIED = 'request_denied_generic';

    public const CONTEXT_HTML   = 'html';
    public const CONTEXT_REST   = 'rest';
    public const CONTEXT_AJAX   = 'ajax';
    public const CONTEXT_XMLRPC = 'xmlrpc';
    public const CONTEXT_HEAD   = 'head';

    /**
     * @var int
     */
    private $status_code;

    /**
     * @var string
     */
    private $message_code;

    /**
     * @var string Opaque validated request ID.
     */
    private $request_id;

    /**
     * @var string
     */
    private $response_context;

    private function __construct(int $status_code, string $message_code, string $request_id, string $response_context)
    {
        $this->status_code      = $status_code;
        $this->message_code     = $message_code;
        $this->request_id       = $request_id;
        $this->response_context = $response_context;
    }

    /**
     * Build the plan for an eligible enforcement outcome in
     * the given request context. The response context is
     * derived from server-known routing (never client
     * negotiation): REST/AJAX/XML-RPC routes keep their
     * shapes, HEAD requests receive headers only,
     * everything else receives the minimal generic page.
     *
     * @throws \InvalidArgumentException When the outcome is not eligible for a plan.
     */
    public static function from_result(WafEnforcementResult $result, RequestContext $context): self
    {
        if (!$result->should_block()) {
            throw new \InvalidArgumentException('Response plans exist only for eligible enforcement outcomes.');
        }

        $request_id = $result->request_id();

        if ($request_id === ''
            || strlen($request_id) > 64
            || preg_match('/^[A-Za-z0-9_\\-]{1,64}$/', $request_id) !== 1) {
            throw new \InvalidArgumentException('Response plan request ID is invalid.');
        }

        return new self(
            self::STATUS_DENIED,
            self::MESSAGE_REQUEST_DENIED,
            $request_id,
            self::derive_context($context)
        );
    }

    private static function derive_context(RequestContext $context): string
    {
        if ($context->method()->value() === 'HEAD') {
            return self::CONTEXT_HEAD;
        }

        $route = $context->route_class();

        if ($route === RouteClass::REST) {
            return self::CONTEXT_REST;
        }

        if ($route === RouteClass::AJAX) {
            return self::CONTEXT_AJAX;
        }

        if ($route === RouteClass::XMLRPC) {
            return self::CONTEXT_XMLRPC;
        }

        return self::CONTEXT_HTML;
    }

    public function status_code(): int
    {
        return $this->status_code;
    }

    public function message_code(): string
    {
        return $this->message_code;
    }

    public function request_id(): string
    {
        return $this->request_id;
    }

    public function response_context(): string
    {
        return $this->response_context;
    }

    /**
     * Secret-free serialization: status, message code,
     * opaque ID, context. Nothing requester-visible beyond
     * what the adapter renders.
     *
     * @return array<string,mixed>
     */
    public function describe(): array
    {
        return [
            'status_code'      => $this->status_code,
            'message_code'     => $this->message_code,
            'request_id'       => $this->request_id,
            'response_context' => $this->response_context,
        ];
    }
}
