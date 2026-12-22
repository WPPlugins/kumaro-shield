<?php

declare(strict_types=1);

namespace Kumaro\Shield\Security\Firewall;

/**
 * Typed policy context adjustment (M6.4 foundation).
 *
 * A conservative, closed classification of the request
 * situation that policy may use to *reduce* a recommendation —
 * never to erase evidence and never to grant access. Editor
 * classes require an actually authenticated administrator or
 * content editor (anonymous admin-path requests classify as
 * OTHER); WEBHOOK is recorded but changes nothing in v1, since
 * webhook handling without registered-route metadata would be
 * a blanket bypass by another name.
 */
final class WafContextAdjustment
{
    public const WP_ADMIN_EDITOR = 'wp_admin_editor';
    public const REST_EDITOR     = 'rest_editor';
    public const AJAX_EDITOR     = 'ajax_editor';
    public const WEBHOOK         = 'webhook';
    public const OTHER           = 'other';

    /**
     * @var array<int,string>
     */
    private const ALL = [
        self::WP_ADMIN_EDITOR,
        self::REST_EDITOR,
        self::AJAX_EDITOR,
        self::WEBHOOK,
        self::OTHER,
    ];

    private function __construct()
    {
    }

    public static function is_valid(string $value): bool
    {
        return in_array($value, self::ALL, true);
    }

    /**
     * Classify from server-known route plus actual
     * authentication state — never from URL substrings or
     * client claims alone.
     */
    public static function classify(RequestContext $context): string
    {
        $route = $context->route_class();

        if ($route === RouteClass::WEBHOOK) {
            return self::WEBHOOK;
        }

        if (!$context->wordpress()->is_authenticated()) {
            return self::OTHER;
        }

        $role = $context->wordpress()->role_class();

        if ($role !== RoleClass::ADMINISTRATOR && $role !== RoleClass::CONTENT_EDITOR) {
            return self::OTHER;
        }

        if ($route === RouteClass::WP_ADMIN) {
            return self::WP_ADMIN_EDITOR;
        }

        if ($route === RouteClass::REST) {
            return self::REST_EDITOR;
        }

        if ($route === RouteClass::AJAX) {
            return self::AJAX_EDITOR;
        }

        return self::OTHER;
    }

    public static function is_editor_adjustment(string $adjustment): bool
    {
        return $adjustment === self::WP_ADMIN_EDITOR
            || $adjustment === self::REST_EDITOR
            || $adjustment === self::AJAX_EDITOR;
    }
}
